import express, { type Request, Response, NextFunction } from "express";
import helmet from "helmet";
import cors from "cors";
import { registerRoutes } from "./routes";
import { registerAuthRoutes } from "./auth";
import { setupGoogleAuth, getSession } from "./googleAuth";
import { setupVite, serveStatic, log } from "./vite";
import { storage } from "./storage";
import { cleanupScheduler } from "./scheduler";
import passport from "passport";
import { 
  validateSessionIntegrity,
  inputSanitizationMiddleware,
  detectSuspiciousPatterns,
  csrfProtection
} from "./security";
import { registerSecurityRoutes } from "./security/api";
import { apiLimiter } from "./security/rateLimiting";

const app = express();

// Trust proxy - required for rate limiting behind reverse proxy
app.set('trust proxy', 1);

// CORS Configuration
const allowedOrigins = process.env.ALLOWED_ORIGINS 
  ? process.env.ALLOWED_ORIGINS.split(',')
  : ['http://localhost:5000', 'http://localhost:3000'];

app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (mobile apps, curl, etc.)
    if (!origin) return callback(null, true);
    
    // In development, allow all origins
    if (process.env.NODE_ENV !== 'production') {
      return callback(null, true);
    }
    
    // In production, check against allowed origins OR allow same-origin requests
    if (allowedOrigins.indexOf(origin) !== -1) {
      return callback(null, true);
    }
    
    // Allow same-origin requests (frontend and backend on same domain)
    // This handles cases like Render where both are served from the same URL
    const requestHost = origin.replace(/^https?:\/\//, '');
    const serverHost = process.env.RENDER_EXTERNAL_URL?.replace(/^https?:\/\//, '') || '';
    
    if (serverHost && requestHost === serverHost) {
      return callback(null, true);
    }
    
    // In production, reject if not in allowed list
    console.warn(`CORS blocked request from origin: ${origin}`);
    callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Enhanced Security headers with strict CSP
app.use(
  helmet({
    contentSecurityPolicy: process.env.NODE_ENV === "production" ? {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:", "https:", "blob:"],
        connectSrc: ["'self'"],
        frameSrc: ["'none'"],
        objectSrc: ["'none'"],
        upgradeInsecureRequests: [],
      },
    } : false,
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true
    },
    noSniff: true,
    xssFilter: true,
    hidePoweredBy: true,
    frameguard: { action: 'deny' },
  })
);

// Request size limits to prevent DOS attacks
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

app.use((req, res, next) => {
  const start = Date.now();
  const path = req.path;
  let capturedJsonResponse: Record<string, any> | undefined = undefined;

  const originalResJson = res.json;
  res.json = function (bodyJson, ...args) {
    capturedJsonResponse = bodyJson;
    return originalResJson.apply(res, [bodyJson, ...args]);
  };

  res.on("finish", () => {
    const duration = Date.now() - start;
    if (path.startsWith("/api")) {
      let logLine = `${req.method} ${path} ${res.statusCode} in ${duration}ms`;
      if (capturedJsonResponse) {
        logLine += ` :: ${JSON.stringify(capturedJsonResponse)}`;
      }

      if (logLine.length > 80) {
        logLine = logLine.slice(0, 79) + "…";
      }

      log(logLine);
    }
  });

  next();
});

(async () => {
  // Initialize database with defaults
  await storage.initializeDefaults();
  
  // Start automatic data cleanup scheduler
  cleanupScheduler.start();
  
  // Setup session middleware
  app.set("trust proxy", 1);
  app.use(getSession());
  app.use(passport.initialize());
  app.use(passport.session());
  
  // Security middleware (order matters!)
  app.use(inputSanitizationMiddleware);
  app.use(detectSuspiciousPatterns);
  app.use(validateSessionIntegrity);
  app.use(csrfProtection);
  
  // Global API rate limiting (applies to all /api routes)
  app.use('/api', apiLimiter);
  
  // Setup Google OAuth (independent of Replit)
  await setupGoogleAuth(app);
  
  // Register security API routes (before auth to ensure CSRF token endpoint is available)
  registerSecurityRoutes(app);
  
  // Register staff/admin authentication routes
  registerAuthRoutes(app);
  
  const server = await registerRoutes(app);

  app.use((err: any, req: Request, res: Response, _next: NextFunction) => {
    const status = err.status || err.statusCode || 500;
    
    console.error('[ERROR]', {
      timestamp: new Date().toISOString(),
      path: req.path,
      method: req.method,
      status,
      error: err.message,
      stack: err.stack,
      ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress
    });
    
    if (process.env.NODE_ENV === 'production') {
      const safeMessage = status >= 500 
        ? 'An unexpected error occurred. Please try again later.' 
        : err.message || 'Bad request';
      
      res.status(status).json({ 
        message: safeMessage,
        code: err.code || 'INTERNAL_ERROR',
        timestamp: new Date().toISOString()
      });
    } else {
      res.status(status).json({ 
        message: err.message || "Internal Server Error",
        code: err.code || 'ERROR',
        stack: err.stack,
        details: err.details
      });
    }
  });

  // importantly only setup vite in development and after
  // setting up all the other routes so the catch-all route
  // doesn't interfere with the other routes
  if (app.get("env") === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  // ALWAYS serve the app on the port specified in the environment variable PORT
  // Other ports are firewalled. Default to 5000 if not specified.
  // this serves both the API and the client.
  // It is the only port that is not firewalled.
  const port = parseInt(process.env.PORT || '5000', 10);
  server.listen({
    port,
    host: "0.0.0.0",
    reusePort: true,
  }, () => {
    log(`serving on port ${port}`);
  });
})();
