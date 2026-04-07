/**
 * Content Protection Middleware
 * Comprehensive protection system against unauthorized scraping and AI training
 */

const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

class ContentProtectionSystem {
    constructor(config = {}) {
        this.config = {
            // Rate limiting settings
            windowMs: config.windowMs || 15 * 60 * 1000, // 15 minutes
            maxRequests: config.maxRequests || 100,
            
            // Bot detection settings
            blockKnownBots: config.blockKnownBots !== false,
            allowedBots: config.allowedBots || ['Googlebot', 'Bingbot'],
            
            // Content protection
            requireAuth: config.requireAuth || false,
            obfuscateContent: config.obfuscateContent || false,
            
            // Anti-AI training measures
            aiCrawlerBlacklist: config.aiCrawlerBlacklist || [
                'GPTBot', 'ChatGPT-User', 'CCBot', 'anthropic-ai',
                'Claude-Web', 'FacebookBot', 'Diffbot', 'Bytespider',
                'Applebot-Extended', 'PerplexityBot', 'YouBot',
                'facebookexternalhit', 'Google-Extended', 'Amazonbot'
            ],
            
            // Honeypot settings
            enableHoneypot: config.enableHoneypot !== false,
            honeypotPath: config.honeypotPath || '/trap',
            
            // Session tracking
            trackSessions: config.trackSessions !== false,
            sessionTimeout: config.sessionTimeout || 30 * 60 * 1000, // 30 minutes
            
            // Custom headers
            customHeaders: config.customHeaders || {}
        };
        
        this.sessions = new Map();
        this.blacklistedIPs = new Set();
        this.suspiciousActivity = new Map();
    }

    /**
     * Rate limiting middleware
     */
    getRateLimiter() {
        return rateLimit({
            windowMs: this.config.windowMs,
            max: this.config.maxRequests,
            message: 'Too many requests from this IP, please try again later.',
            standardHeaders: true,
            legacyHeaders: false,
            handler: (req, res) => {
                this.logSuspiciousActivity(req.ip, 'rate_limit_exceeded');
                res.status(429).json({
                    error: 'Rate limit exceeded',
                    retryAfter: Math.ceil(this.config.windowMs / 1000)
                });
            }
        });
    }

    /**
     * Main protection middleware
     */
    protect() {
        return async (req, res, next) => {
            try {
                // Check if IP is blacklisted
                if (this.blacklistedIPs.has(req.ip)) {
                    return res.status(403).json({ error: 'Access denied' });
                }

                // Check User-Agent for known AI crawlers
                const userAgent = req.headers['user-agent'] || '';
                if (this.isAICrawler(userAgent)) {
                    this.logSuspiciousActivity(req.ip, 'ai_crawler_detected', userAgent);
                    return res.status(403).json({ 
                        error: 'AI crawlers are not permitted',
                        message: 'This content is protected from AI training. Please respect our robots.txt'
                    });
                }

                // Detect suspicious patterns
                if (this.detectSuspiciousPatterns(req)) {
                    this.logSuspiciousActivity(req.ip, 'suspicious_pattern');
                    return res.status(403).json({ error: 'Suspicious activity detected' });
                }

                // Add security headers
                this.addSecurityHeaders(res);

                // Track session if enabled
                if (this.config.trackSessions) {
                    this.trackSession(req);
                }

                // Check for rapid sequential requests (bot behavior)
                if (this.isRapidRequesting(req.ip)) {
                    return res.status(429).json({ error: 'Please slow down your requests' });
                }

                next();
            } catch (error) {
                console.error('Protection middleware error:', error);
                next();
            }
        };
    }

    /**
     * Check if User-Agent belongs to AI crawler
     */
    isAICrawler(userAgent) {
        const lowerUA = userAgent.toLowerCase();
        return this.config.aiCrawlerBlacklist.some(bot => 
            lowerUA.includes(bot.toLowerCase())
        );
    }

    /**
     * Detect suspicious request patterns
     */
    detectSuspiciousPatterns(req) {
        const patterns = [
            // No User-Agent
            !req.headers['user-agent'],
            
            // Suspicious User-Agent patterns
            /python-requests|scrapy|curl|wget|libwww|httpunit|nutch/i.test(req.headers['user-agent']),
            
            // Missing common headers
            !req.headers['accept'],
            !req.headers['accept-language'],
            
            // Suspicious Accept headers (bots often use */*)
            req.headers['accept'] === '*/*' && !req.headers['referer'],
            
            // Direct access to deep pages without referer
            req.path.split('/').length > 3 && !req.headers['referer']
        ];

        return patterns.filter(Boolean).length >= 2;
    }

    /**
     * Add security headers
     */
    addSecurityHeaders(res) {
        const headers = {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'SAMEORIGIN',
            'X-Robots-Tag': 'noai, noimageai',
            'X-Content-Protection': 'active',
            'Cache-Control': 'private, no-cache, no-store, must-revalidate',
            ...this.config.customHeaders
        };

        Object.entries(headers).forEach(([key, value]) => {
            res.setHeader(key, value);
        });
    }

    /**
     * Track session activity
     */
    trackSession(req) {
        const sessionId = req.ip;
        const now = Date.now();
        
        if (!this.sessions.has(sessionId)) {
            this.sessions.set(sessionId, {
                firstSeen: now,
                lastSeen: now,
                requestCount: 1,
                paths: new Set([req.path])
            });
        } else {
            const session = this.sessions.get(sessionId);
            session.lastSeen = now;
            session.requestCount++;
            session.paths.add(req.path);
            
            // Detect scraping behavior
            if (session.requestCount > 50 && session.paths.size > 30) {
                this.logSuspiciousActivity(req.ip, 'possible_scraping');
            }
        }
    }

    /**
     * Check for rapid requesting patterns
     */
    isRapidRequesting(ip) {
        const activity = this.suspiciousActivity.get(ip);
        if (!activity) return false;
        
        const recentActivity = activity.filter(a => 
            Date.now() - a.timestamp < 60000 // Last minute
        );
        
        return recentActivity.length > 20;
    }

    /**
     * Log suspicious activity
     */
    logSuspiciousActivity(ip, type, details = '') {
        if (!this.suspiciousActivity.has(ip)) {
            this.suspiciousActivity.set(ip, []);
        }
        
        const activity = {
            timestamp: Date.now(),
            type,
            details
        };
        
        this.suspiciousActivity.get(ip).push(activity);
        
        // Auto-blacklist after multiple violations
        const violations = this.suspiciousActivity.get(ip).filter(a => 
            Date.now() - a.timestamp < 3600000 // Last hour
        );
        
        if (violations.length > 5) {
            this.blacklistedIPs.add(ip);
            console.log(`IP ${ip} has been blacklisted due to suspicious activity`);
        }
        
        console.log(`Suspicious activity: ${type} from ${ip}`, details);
    }

    /**
     * Honeypot middleware to catch bots
     */
    honeypot() {
        return (req, res, next) => {
            if (req.path === this.config.honeypotPath) {
                this.logSuspiciousActivity(req.ip, 'honeypot_triggered');
                this.blacklistedIPs.add(req.ip);
                return res.status(403).json({ error: 'Access permanently denied' });
            }
            next();
        };
    }

    /**
     * Content obfuscation middleware
     */
    obfuscateContent() {
        return (req, res, next) => {
            const originalSend = res.send;
            res.send = function(data) {
                if (typeof data === 'string' && res.getHeader('Content-Type')?.includes('html')) {
                    // Add anti-copy JavaScript
                    const protection = `
                        <script>
                        (function() {
                            // Disable right-click
                            document.addEventListener('contextmenu', e => e.preventDefault());
                            
                            // Disable text selection
                            document.addEventListener('selectstart', e => e.preventDefault());
                            
                            // Disable copy
                            document.addEventListener('copy', e => e.preventDefault());
                            
                            // Detect DevTools
                            let devtools = {open: false, orientation: null};
                            setInterval(() => {
                                if (window.outerHeight - window.innerHeight > 100 || 
                                    window.outerWidth - window.innerWidth > 100) {
                                    if (!devtools.open) {
                                        devtools.open = true;
                                        document.body.innerHTML = '<h1>DevTools detected. Access denied.</h1>';
                                    }
                                }
                            }, 500);
                        })();
                        </script>
                    `;
                    data = data.replace('</body>', protection + '</body>');
                }
                originalSend.call(this, data);
            };
            next();
        };
    }

    /**
     * Clean up old sessions periodically
     */
    cleanupSessions() {
        const now = Date.now();
        for (const [ip, session] of this.sessions.entries()) {
            if (now - session.lastSeen > this.config.sessionTimeout) {
                this.sessions.delete(ip);
            }
        }
    }

    /**
     * Get protection statistics
     */
    getStats() {
        return {
            activeSessions: this.sessions.size,
            blacklistedIPs: this.blacklistedIPs.size,
            suspiciousIPs: this.suspiciousActivity.size,
            timestamp: new Date().toISOString()
        };
    }
}

module.exports = ContentProtectionSystem;
