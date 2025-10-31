import type { Request, Response, NextFunction } from "express";
import { storage } from "../storage";
import crypto from "crypto";

declare module 'express-session' {
  interface SessionData {
    ip?: string;
    createdAt?: number;
    csrfToken?: string;
  }
}

const loginAttempts = new Map<string, { count: number; lockoutUntil?: number; lastAttempt: number }>();
const suspiciousActivity = new Map<string, number[]>();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;
const SUSPICIOUS_THRESHOLD = 10;
const SUSPICIOUS_WINDOW = 60 * 1000;

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  const ip = typeof forwarded === 'string' 
    ? forwarded.split(',')[0].trim()
    : req.socket.remoteAddress || 'unknown';
  return ip;
}

export function trackLoginAttempt(req: Request, success: boolean): boolean {
  const ip = getClientIp(req);
  const now = Date.now();
  
  if (!loginAttempts.has(ip)) {
    loginAttempts.set(ip, { count: 0, lastAttempt: now });
  }
  
  const record = loginAttempts.get(ip)!;
  
  if (record.lockoutUntil && now < record.lockoutUntil) {
    return false;
  }
  
  if (record.lockoutUntil && now >= record.lockoutUntil) {
    record.count = 0;
    record.lockoutUntil = undefined;
  }
  
  if (success) {
    record.count = 0;
    record.lockoutUntil = undefined;
    return true;
  }
  
  record.count++;
  record.lastAttempt = now;
  
  if (record.count >= MAX_LOGIN_ATTEMPTS) {
    record.lockoutUntil = now + LOCKOUT_DURATION;
    return false;
  }
  
  return true;
}

export function isAccountLocked(req: Request): { locked: boolean; remainingTime?: number } {
  const ip = getClientIp(req);
  const record = loginAttempts.get(ip);
  
  if (!record || !record.lockoutUntil) {
    return { locked: false };
  }
  
  const now = Date.now();
  if (now >= record.lockoutUntil) {
    record.count = 0;
    record.lockoutUntil = undefined;
    return { locked: false };
  }
  
  return {
    locked: true,
    remainingTime: Math.ceil((record.lockoutUntil - now) / 1000)
  };
}

export function trackSuspiciousActivity(req: Request): boolean {
  const ip = getClientIp(req);
  const now = Date.now();
  
  if (!suspiciousActivity.has(ip)) {
    suspiciousActivity.set(ip, []);
  }
  
  const timestamps = suspiciousActivity.get(ip)!;
  timestamps.push(now);
  
  const recentActivity = timestamps.filter(t => now - t < SUSPICIOUS_WINDOW);
  suspiciousActivity.set(ip, recentActivity);
  
  return recentActivity.length > SUSPICIOUS_THRESHOLD;
}

export async function securityLogger(req: Request, event: string, details?: any): Promise<void> {
  const ip = getClientIp(req);
  const userAgent = req.headers['user-agent'] || 'unknown';
  const userId = req.session?.userId;
  const username = req.session?.username;
  
  const logEntry = {
    timestamp: new Date().toISOString(),
    ip,
    userAgent,
    userId,
    username,
    event,
    details,
    path: req.path,
    method: req.method,
  };
  
  console.log('[SECURITY]', JSON.stringify(logEntry));
  
  if (userId && username && req.session?.role) {
    try {
      await storage.createActivityLog({
        userId,
        username,
        userRole: req.session.role,
        action: 'security',
        entityType: event,
        entityId: null,
        details: JSON.stringify({ ip, event, ...details })
      });
    } catch (error) {
      console.error('Failed to log security event:', error);
    }
  }
}

export function sanitizeInput(input: any): any {
  if (typeof input === 'string') {
    return input
      .replace(/[<>]/g, '')
      .replace(/javascript:/gi, '')
      .replace(/on\w+\s*=/gi, '')
      .trim();
  }
  
  if (Array.isArray(input)) {
    return input.map(sanitizeInput);
  }
  
  if (typeof input === 'object' && input !== null) {
    const sanitized: any = {};
    for (const key in input) {
      sanitized[key] = sanitizeInput(input[key]);
    }
    return sanitized;
  }
  
  return input;
}

export function validateSessionIntegrity(req: Request, res: Response, next: NextFunction) {
  if (req.session?.userId) {
    const sessionIp = req.session.ip || getClientIp(req);
    const currentIp = getClientIp(req);
    
    if (process.env.NODE_ENV === 'production' && sessionIp !== currentIp) {
      securityLogger(req, 'session_ip_mismatch', {
        sessionIp,
        currentIp,
        userId: req.session.userId
      });
      
      req.session.destroy((err) => {
        if (err) console.error('Session destroy error:', err);
      });
      
      return res.status(401).json({ 
        message: 'Session invalid. Please login again.',
        code: 'SESSION_IP_MISMATCH'
      });
    }
    
    const sessionCreated = req.session.createdAt || Date.now();
    const maxSessionAge = 24 * 60 * 60 * 1000;
    
    if (Date.now() - sessionCreated > maxSessionAge) {
      securityLogger(req, 'session_expired', {
        userId: req.session.userId,
        sessionAge: Date.now() - sessionCreated
      });
      
      req.session.destroy((err) => {
        if (err) console.error('Session destroy error:', err);
      });
      
      return res.status(401).json({ 
        message: 'Session expired. Please login again.',
        code: 'SESSION_EXPIRED'
      });
    }
  }
  
  next();
}

export function preventTimingAttacks(fn: () => Promise<boolean>): Promise<boolean> {
  const start = Date.now();
  const minDuration = 100;
  
  return fn().then(async (result) => {
    const elapsed = Date.now() - start;
    if (elapsed < minDuration) {
      await new Promise(resolve => setTimeout(resolve, minDuration - elapsed));
    }
    return result;
  });
}

export function generateCSRFToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function validateCSRFToken(req: Request): boolean {
  const token = req.headers['x-csrf-token'] || req.body._csrf;
  const sessionToken = req.session?.csrfToken;
  
  if (!token || !sessionToken) {
    return false;
  }
  
  return crypto.timingSafeEqual(
    Buffer.from(String(token)),
    Buffer.from(String(sessionToken))
  );
}

export function csrfProtection(req: Request, res: Response, next: NextFunction) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    if (!req.session?.csrfToken) {
      req.session.csrfToken = generateCSRFToken();
    }
    return next();
  }
  
  const exemptPaths = [
    '/api/auth/login',
    '/api/health',
    '/api/server-time',
  ];
  
  const isWebhook = req.path.includes('/webhook') || req.path.includes('/whatsapp');
  const isExempt = exemptPaths.some(path => req.path === path);
  
  if (isWebhook || isExempt) {
    return next();
  }
  
  if (!req.session?.csrfToken) {
    req.session.csrfToken = generateCSRFToken();
    
    return res.status(403).json({ 
      message: 'CSRF token not initialized. Please make a GET request first or login.',
      code: 'CSRF_TOKEN_NOT_INITIALIZED',
      csrfToken: req.session.csrfToken
    });
  }
  
  if (!validateCSRFToken(req)) {
    securityLogger(req, 'csrf_validation_failed', {
      path: req.path,
      method: req.method
    });
    
    return res.status(403).json({ 
      message: 'Invalid security token. Please refresh the page.',
      code: 'CSRF_TOKEN_INVALID'
    });
  }
  
  next();
}

export function inputSanitizationMiddleware(req: Request, res: Response, next: NextFunction) {
  if (req.body) {
    req.body = sanitizeInput(req.body);
  }
  if (req.query) {
    req.query = sanitizeInput(req.query);
  }
  if (req.params) {
    req.params = sanitizeInput(req.params);
  }
  next();
}

export function detectSuspiciousPatterns(req: Request, res: Response, next: NextFunction) {
  const body = JSON.stringify(req.body || {});
  const query = JSON.stringify(req.query || {});
  
  const sqlInjectionPatterns = [
    /(\bUNION\b.*\bSELECT\b)/i,
    /(\bSELECT\b.*\bFROM\b.*\bWHERE\b)/i,
    /(\bINSERT\b.*\bINTO\b)/i,
    /(\bDELETE\b.*\bFROM\b)/i,
    /(\bDROP\b.*\bTABLE\b)/i,
    /(\bUPDATE\b.*\bSET\b)/i,
    /(--|\#|\/\*|\*\/)/,
    /(\bOR\b.*=.*)/i,
    /(\bAND\b.*=.*)/i,
  ];
  
  const xssPatterns = [
    /<script[^>]*>.*<\/script>/i,
    /javascript:/i,
    /on\w+\s*=/i,
    /<iframe/i,
    /<object/i,
    /<embed/i,
  ];
  
  const commandInjectionPatterns = [
    /[;&|`$]/,
    /\$\(/,
    /\$\{/,
  ];
  
  const allPatterns = [...sqlInjectionPatterns, ...xssPatterns, ...commandInjectionPatterns];
  
  for (const pattern of allPatterns) {
    if (pattern.test(body) || pattern.test(query)) {
      securityLogger(req, 'malicious_pattern_detected', {
        pattern: pattern.source,
        path: req.path
      });
      
      return res.status(400).json({ 
        message: 'Invalid request detected',
        code: 'MALICIOUS_INPUT'
      });
    }
  }
  
  next();
}

export function cleanupSecurityMaps() {
  const now = Date.now();
  const expiryTime = 60 * 60 * 1000;
  
  Array.from(loginAttempts.entries()).forEach(([ip, record]) => {
    if (now - record.lastAttempt > expiryTime) {
      loginAttempts.delete(ip);
    }
  });
  
  Array.from(suspiciousActivity.entries()).forEach(([ip, timestamps]) => {
    const recent = timestamps.filter((t: number) => now - t < expiryTime);
    if (recent.length === 0) {
      suspiciousActivity.delete(ip);
    }
  });
}

setInterval(cleanupSecurityMaps, 60 * 60 * 1000);
