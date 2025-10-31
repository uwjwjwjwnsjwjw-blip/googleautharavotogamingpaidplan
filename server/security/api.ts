import type { Express } from "express";
import { requireAdmin } from "../auth";
import { getSecurityMetrics, generateSecurityReport } from "./monitoring";
import { generateCSRFToken } from "./index";

export function registerSecurityRoutes(app: Express) {
  app.get("/api/security/csrf-token", (req, res) => {
    if (!req.session.csrfToken) {
      req.session.csrfToken = generateCSRFToken();
    }
    
    res.json({ csrfToken: req.session.csrfToken });
  });
  
  app.get("/api/security/metrics", requireAdmin, (req, res) => {
    const metrics = getSecurityMetrics();
    res.json(metrics);
  });
  
  app.get("/api/security/report", requireAdmin, (req, res) => {
    const report = generateSecurityReport();
    res.setHeader('Content-Type', 'text/plain');
    res.send(report);
  });
  
  app.get("/api/security/health", (req, res) => {
    res.json({
      status: 'protected',
      features: [
        'Account Lockout (5 attempts / 15 min)',
        'Advanced Rate Limiting',
        'CSRF Protection',
        'Input Sanitization',
        'SQL Injection Prevention',
        'XSS Protection',
        'Session Security (IP binding, timeout)',
        'Security Logging & Audit Trail',
        'Malicious Pattern Detection',
        'Timing Attack Prevention'
      ],
      timestamp: new Date().toISOString()
    });
  });
}
