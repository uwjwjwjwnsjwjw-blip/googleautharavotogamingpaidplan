import type { Express, Request, Response, NextFunction } from "express";
import { storage } from "./storage";
import { loginSchema } from "@shared/schema";
import { 
  trackLoginAttempt, 
  isAccountLocked, 
  securityLogger,
  getClientIp,
  preventTimingAttacks
} from "./security";
import { 
  strictLoginLimiter,
  webhookLimiter,
  publicApiLimiter
} from "./security/rateLimiting";

export { webhookLimiter, publicApiLimiter };

export const loginLimiter = strictLoginLimiter;

export async function loginHandler(req: Request, res: Response) {
  try {
    const lockStatus = isAccountLocked(req);
    if (lockStatus.locked) {
      await securityLogger(req, 'login_attempt_while_locked', {
        remainingTime: lockStatus.remainingTime
      });
      
      return res.status(429).json({ 
        message: `Account temporarily locked. Please try again in ${lockStatus.remainingTime} seconds.`,
        code: 'ACCOUNT_LOCKED',
        remainingTime: lockStatus.remainingTime
      });
    }
    
    const { username, password } = loginSchema.parse(req.body);
    
    const user = await preventTimingAttacks(async () => {
      const validUser = await storage.validatePassword(username, password);
      return !!validUser;
    }).then(async (isValid) => {
      if (isValid) {
        return await storage.validatePassword(username, password);
      }
      return null;
    });
    
    if (!user) {
      trackLoginAttempt(req, false);
      
      await securityLogger(req, 'login_failed', {
        username,
        ip: getClientIp(req)
      });
      
      return res.status(401).json({ 
        message: "Invalid username or password",
        code: 'INVALID_CREDENTIALS'
      });
    }
    
    trackLoginAttempt(req, true);
    
    await new Promise<void>((resolve, reject) => {
      req.session.regenerate((err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
    });
    
    req.session.userId = user.id;
    req.session.username = user.username!;
    req.session.role = user.role!;
    req.session.createdAt = Date.now();
    req.session.ip = getClientIp(req);
    
    const loginMethod = req.session.googleVerified 
      ? `two-step auth (Google: ${req.session.googleEmail})` 
      : 'direct login';
    
    await storage.createActivityLog({
      userId: user.id,
      username: user.username!,
      userRole: user.role!,
      action: 'login',
      entityType: null,
      entityId: null,
      details: `${user.role} logged in via ${loginMethod} from IP ${getClientIp(req)}`
    });
    
    await securityLogger(req, 'login_success', {
      userId: user.id,
      username: user.username,
      role: user.role,
      loginMethod
    });
    
    const csrfToken = req.session.csrfToken || (await import('./security')).generateCSRFToken();
    req.session.csrfToken = csrfToken;
    
    res.json({
      id: user.id,
      username: user.username,
      role: user.role,
      googleEmail: req.session.googleEmail,
      csrfToken: csrfToken
    });
  } catch (error: any) {
    await securityLogger(req, 'login_error', {
      error: error.message
    });
    
    res.status(400).json({ 
      message: error.message,
      code: 'LOGIN_ERROR'
    });
  }
}

export async function logoutHandler(req: Request, res: Response) {
  const userId = req.session?.userId;
  const username = req.session?.username;
  
  if (userId && username) {
    await securityLogger(req, 'logout', {
      userId,
      username
    });
  }
  
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ 
        message: "Failed to logout",
        code: 'LOGOUT_ERROR'
      });
    }
    res.clearCookie("connect.sid");
    res.json({ message: "Logged out successfully" });
  });
}

export async function getCurrentUserHandler(req: Request, res: Response) {
  if (!req.session?.csrfToken) {
    req.session.csrfToken = (await import('./security')).generateCSRFToken();
  }
  
  // Check if user is authenticated via staff/admin login
  if (req.session.userId) {
    try {
      const user = await storage.getUserById(req.session.userId);
      if (!user) {
        return res.status(404).json({ message: "User not found" });
      }
      
      return res.json({
        id: user.id,
        username: user.username,
        role: user.role,
        googleEmail: req.session.googleEmail,
        onboardingCompleted: user.onboardingCompleted === 1,
        twoStepComplete: true,
        csrfToken: req.session.csrfToken
      });
    } catch (error: any) {
      return res.status(500).json({ message: error.message });
    }
  }
  
  // Check if Google authentication is verified but no staff login yet
  if (req.session.googleVerified) {
    return res.status(200).json({
      googleVerified: true,
      googleEmail: req.session.googleEmail,
      needsStaffLogin: true,
      csrfToken: req.session.csrfToken
    });
  }
  
  // Not authenticated at all but provide CSRF token for login
  return res.status(401).json({ 
    message: "Not authenticated",
    csrfToken: req.session.csrfToken
  });
}

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  // Require staff/admin login (Google OAuth is optional)
  if (!req.session.userId) {
    return res.status(401).json({ message: "Authentication required" });
  }
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (!req.session.userId) {
    return res.status(401).json({ message: "Authentication required" });
  }
  if (req.session.role !== "admin") {
    return res.status(403).json({ message: "Admin access required" });
  }
  next();
}

export function requireAdminOrStaff(req: Request, res: Response, next: NextFunction) {
  if (!req.session.userId) {
    return res.status(401).json({ message: "Authentication required" });
  }
  if (req.session.role !== "admin" && req.session.role !== "staff") {
    return res.status(403).json({ message: "Admin or staff access required" });
  }
  next();
}

export function registerAuthRoutes(app: Express) {
  // Staff/Admin username/password authentication routes
  app.post("/api/auth/login", loginLimiter, loginHandler);
  app.post("/api/auth/logout", logoutHandler);
  app.get("/api/auth/me", getCurrentUserHandler);
  
  app.post("/api/auth/complete-onboarding", requireAuth, async (req: Request, res: Response) => {
    try {
      if (!req.session.userId) {
        return res.status(401).json({ message: "Not authenticated" });
      }
      await storage.updateUserOnboarding(req.session.userId, true);
      res.json({ success: true });
    } catch (error: any) {
      res.status(500).json({ message: error.message });
    }
  });
}

// Extend Express session types
declare module "express-session" {
  interface SessionData {
    userId: string;
    username: string;
    role: string;
    googleVerified: boolean;
    googleUserId: string;
    googleEmail: string;
  }
}
