import type { Request } from "express";
import { securityLogger } from "./index";

interface SecurityMetrics {
  failedLogins: number;
  blockedRequests: number;
  csrfFailures: number;
  suspiciousActivity: number;
  accountLockouts: number;
  sessionViolations: number;
}

const metrics: SecurityMetrics = {
  failedLogins: 0,
  blockedRequests: 0,
  csrfFailures: 0,
  suspiciousActivity: 0,
  accountLockouts: 0,
  sessionViolations: 0,
};

const resetInterval = 60 * 60 * 1000;

export function recordFailedLogin(req: Request) {
  metrics.failedLogins++;
  if (metrics.failedLogins > 10) {
    securityLogger(req, 'high_failed_login_rate', {
      count: metrics.failedLogins,
      timeWindow: '1 hour'
    });
  }
}

export function recordBlockedRequest(req: Request, reason: string) {
  metrics.blockedRequests++;
  securityLogger(req, 'request_blocked', { reason });
}

export function recordCSRFFailure(req: Request) {
  metrics.csrfFailures++;
  if (metrics.csrfFailures > 5) {
    securityLogger(req, 'high_csrf_failure_rate', {
      count: metrics.csrfFailures,
      timeWindow: '1 hour'
    });
  }
}

export function recordSuspiciousActivity(req: Request, details: any) {
  metrics.suspiciousActivity++;
  securityLogger(req, 'suspicious_activity_detected', details);
}

export function recordAccountLockout(req: Request) {
  metrics.accountLockouts++;
  securityLogger(req, 'account_locked', {
    count: metrics.accountLockouts
  });
}

export function recordSessionViolation(req: Request, reason: string) {
  metrics.sessionViolations++;
  securityLogger(req, 'session_violation', { reason });
}

export function getSecurityMetrics(): SecurityMetrics {
  return { ...metrics };
}

export function resetMetrics() {
  metrics.failedLogins = 0;
  metrics.blockedRequests = 0;
  metrics.csrfFailures = 0;
  metrics.suspiciousActivity = 0;
  metrics.accountLockouts = 0;
  metrics.sessionViolations = 0;
}

setInterval(resetMetrics, resetInterval);

export function generateSecurityReport(): string {
  const report = `
═══════════════════════════════════════════════
  SECURITY METRICS REPORT (Last Hour)
═══════════════════════════════════════════════
  Failed Logins:        ${metrics.failedLogins}
  Blocked Requests:     ${metrics.blockedRequests}
  CSRF Failures:        ${metrics.csrfFailures}
  Suspicious Activity:  ${metrics.suspiciousActivity}
  Account Lockouts:     ${metrics.accountLockouts}
  Session Violations:   ${metrics.sessionViolations}
═══════════════════════════════════════════════
  Generated: ${new Date().toISOString()}
═══════════════════════════════════════════════
  `.trim();
  
  return report;
}

setInterval(() => {
  const report = generateSecurityReport();
  console.log('\n' + report + '\n');
}, resetInterval);
