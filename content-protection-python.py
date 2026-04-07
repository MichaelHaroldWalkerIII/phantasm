"""
Content Protection System for Python Web Applications
Comprehensive protection against AI crawling and content scraping
"""

import re
import time
import hashlib
import json
from datetime import datetime, timedelta
from functools import wraps
from collections import defaultdict
from typing import Dict, List, Optional, Set, Callable
from ipaddress import ip_address, ip_network

class ContentProtectionSystem:
    """Main content protection system for Python web applications"""
    
    # Known AI crawler User-Agents
    AI_CRAWLERS = {
        'GPTBot', 'ChatGPT-User', 'CCBot', 'anthropic-ai', 'Claude-Web',
        'Google-Extended', 'FacebookBot', 'Diffbot', 'Bytespider',
        'Applebot-Extended', 'PerplexityBot', 'YouBot', 'Amazonbot',
        'SemrushBot', 'AhrefsBot', 'DataForSeoBot', 'MJ12bot', 'DotBot',
        'PetalBot', 'Baiduspider', 'Sogou', 'YandexBot', 'facebookexternalhit',
        'LinkedInBot', 'WhatsApp', 'Slackbot', 'TwitterBot', 'TelegramBot',
        'DiscordBot', 'Scrapy', 'curl', 'wget', 'python-requests',
        'node-fetch', 'Java', 'Ruby', 'Go-http-client', 'PHP', 'Postman',
        'insomnia', 'HTTPie'
    }
    
    # Suspicious User-Agent patterns
    SUSPICIOUS_PATTERNS = [
        r'python-requests', r'scrapy', r'curl', r'wget', r'libwww',
        r'httpunit', r'nutch', r'spider', r'crawl', r'bot', r'scrape'
    ]
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize the protection system with configuration"""
        self.config = {
            'rate_limit_window': 900,  # 15 minutes in seconds
            'max_requests_per_window': 100,
            'block_ai_crawlers': True,
            'require_auth': False,
            'enable_honeypot': True,
            'track_sessions': True,
            'auto_blacklist_threshold': 5,
            'suspicious_paths_limit': 30,
            'rapid_request_threshold': 20,
            'rapid_request_window': 60,  # 1 minute
            **(config or {})
        }
        
        # Storage for tracking
        self.request_counts: Dict[str, List[float]] = defaultdict(list)
        self.blacklisted_ips: Set[str] = set()
        self.sessions: Dict[str, Dict] = {}
        self.suspicious_activity: Dict[str, List[Dict]] = defaultdict(list)
        self.honeypot_triggers: Set[str] = set()
    
    def check_request(self, request_info: Dict) -> tuple[bool, Optional[str]]:
        """
        Check if a request should be allowed
        Returns: (allowed: bool, reason: Optional[str])
        """
        ip = request_info.get('ip')
        user_agent = request_info.get('user_agent', '')
        path = request_info.get('path', '')
        headers = request_info.get('headers', {})
        
        # Check blacklist
        if ip in self.blacklisted_ips:
            return False, "IP is blacklisted"
        
        # Check for AI crawlers
        if self.config['block_ai_crawlers'] and self.is_ai_crawler(user_agent):
            self.log_suspicious_activity(ip, 'ai_crawler', user_agent)
            return False, "AI crawlers are not permitted"
        
        # Check for suspicious patterns
        if self.detect_suspicious_patterns(request_info):
            self.log_suspicious_activity(ip, 'suspicious_pattern')
            return False, "Suspicious activity detected"
        
        # Check rate limiting
        if not self.check_rate_limit(ip):
            self.log_suspicious_activity(ip, 'rate_limit_exceeded')
            return False, "Rate limit exceeded"
        
        # Check for rapid requesting (bot behavior)
        if self.is_rapid_requesting(ip):
            return False, "Too many rapid requests"
        
        # Track session
        if self.config['track_sessions']:
            self.track_session(ip, path)
        
        return True, None
    
    def is_ai_crawler(self, user_agent: str) -> bool:
        """Check if the User-Agent belongs to an AI crawler"""
        if not user_agent:
            return False
        
        user_agent_lower = user_agent.lower()
        return any(crawler.lower() in user_agent_lower for crawler in self.AI_CRAWLERS)
    
    def detect_suspicious_patterns(self, request_info: Dict) -> bool:
        """Detect suspicious request patterns"""
        user_agent = request_info.get('user_agent', '')
        headers = request_info.get('headers', {})
        path = request_info.get('path', '')
        
        suspicious_indicators = [
            # No User-Agent
            not user_agent,
            
            # Suspicious User-Agent patterns
            any(re.search(pattern, user_agent, re.I) for pattern in self.SUSPICIOUS_PATTERNS),
            
            # Missing common headers
            'accept' not in headers,
            'accept-language' not in headers,
            
            # Suspicious Accept header
            headers.get('accept') == '*/*' and 'referer' not in headers,
            
            # Deep path access without referer
            len(path.split('/')) > 3 and 'referer' not in headers
        ]
        
        # If 2+ indicators, consider suspicious
        return sum(suspicious_indicators) >= 2
    
    def check_rate_limit(self, ip: str) -> bool:
        """Check if IP has exceeded rate limit"""
        current_time = time.time()
        window_start = current_time - self.config['rate_limit_window']
        
        # Clean old requests
        self.request_counts[ip] = [
            t for t in self.request_counts[ip]
            if t > window_start
        ]
        
        # Add current request
        self.request_counts[ip].append(current_time)
        
        # Check limit
        return len(self.request_counts[ip]) <= self.config['max_requests_per_window']
    
    def is_rapid_requesting(self, ip: str) -> bool:
        """Check for rapid request patterns (bot behavior)"""
        current_time = time.time()
        window_start = current_time - self.config['rapid_request_window']
        
        recent_requests = [
            t for t in self.request_counts.get(ip, [])
            if t > window_start
        ]
        
        return len(recent_requests) > self.config['rapid_request_threshold']
    
    def track_session(self, ip: str, path: str):
        """Track session activity for pattern detection"""
        current_time = time.time()
        
        if ip not in self.sessions:
            self.sessions[ip] = {
                'first_seen': current_time,
                'last_seen': current_time,
                'request_count': 1,
                'paths': {path}
            }
        else:
            session = self.sessions[ip]
            session['last_seen'] = current_time
            session['request_count'] += 1
            session['paths'].add(path)
            
            # Detect scraping behavior
            if (session['request_count'] > 50 and 
                len(session['paths']) > self.config['suspicious_paths_limit']):
                self.log_suspicious_activity(ip, 'possible_scraping')
    
    def log_suspicious_activity(self, ip: str, activity_type: str, details: str = ''):
        """Log suspicious activity and auto-blacklist if threshold exceeded"""
        activity = {
            'timestamp': time.time(),
            'type': activity_type,
            'details': details
        }
        
        self.suspicious_activity[ip].append(activity)
        
        # Check for auto-blacklist
        recent_activities = [
            a for a in self.suspicious_activity[ip]
            if time.time() - a['timestamp'] < 3600  # Last hour
        ]
        
        if len(recent_activities) >= self.config['auto_blacklist_threshold']:
            self.blacklist_ip(ip)
            print(f"IP {ip} auto-blacklisted due to suspicious activity")
    
    def blacklist_ip(self, ip: str):
        """Add IP to blacklist"""
        self.blacklisted_ips.add(ip)
    
    def whitelist_ip(self, ip: str):
        """Remove IP from blacklist"""
        self.blacklisted_ips.discard(ip)
    
    def get_stats(self) -> Dict:
        """Get protection statistics"""
        return {
            'active_sessions': len(self.sessions),
            'blacklisted_ips': len(self.blacklisted_ips),
            'suspicious_ips': len(self.suspicious_activity),
            'timestamp': datetime.now().isoformat()
        }
    
    def cleanup_old_data(self):
        """Clean up old session and activity data"""
        current_time = time.time()
        timeout = 1800  # 30 minutes
        
        # Clean sessions
        self.sessions = {
            ip: session for ip, session in self.sessions.items()
            if current_time - session['last_seen'] < timeout
        }
        
        # Clean suspicious activity older than 24 hours
        day_ago = current_time - 86400
        for ip in list(self.suspicious_activity.keys()):
            self.suspicious_activity[ip] = [
                a for a in self.suspicious_activity[ip]
                if a['timestamp'] > day_ago
            ]
            if not self.suspicious_activity[ip]:
                del self.suspicious_activity[ip]


# Flask middleware implementation
def flask_protection_middleware(protection_system: ContentProtectionSystem):
    """Flask middleware for content protection"""
    from flask import request, abort, jsonify, make_response
    
    def middleware():
        """Process each request through protection system"""
        request_info = {
            'ip': request.remote_addr,
            'user_agent': request.headers.get('User-Agent', ''),
            'path': request.path,
            'headers': dict(request.headers)
        }
        
        allowed, reason = protection_system.check_request(request_info)
        
        if not allowed:
            response = make_response(jsonify({
                'error': 'Access denied',
                'reason': reason
            }), 403)
            
            # Add security headers
            response.headers['X-Robots-Tag'] = 'noai, noimageai'
            response.headers['X-Content-Protection'] = 'active'
            response.headers['Cache-Control'] = 'private, no-cache, no-store'
            
            return response
    
    return middleware


# Django middleware implementation
class DjangoProtectionMiddleware:
    """Django middleware for content protection"""
    
    def __init__(self, get_response):
        self.get_response = get_response
        self.protection_system = ContentProtectionSystem()
    
    def __call__(self, request):
        # Process request
        request_info = {
            'ip': self.get_client_ip(request),
            'user_agent': request.META.get('HTTP_USER_AGENT', ''),
            'path': request.path,
            'headers': self.get_headers(request)
        }
        
        allowed, reason = self.protection_system.check_request(request_info)
        
        if not allowed:
            from django.http import JsonResponse
            response = JsonResponse({
                'error': 'Access denied',
                'reason': reason
            }, status=403)
            
            # Add security headers
            response['X-Robots-Tag'] = 'noai, noimageai'
            response['X-Content-Protection'] = 'active'
            response['Cache-Control'] = 'private, no-cache, no-store'
            
            return response
        
        # Process response
        response = self.get_response(request)
        
        # Add security headers to all responses
        response['X-Robots-Tag'] = 'noai, noimageai'
        response['X-Content-Protection'] = 'active'
        
        return response
    
    def get_client_ip(self, request):
        """Get client IP from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
    
    def get_headers(self, request):
        """Extract headers from Django request"""
        headers = {}
        for key, value in request.META.items():
            if key.startswith('HTTP_'):
                header_name = key[5:].replace('_', '-').lower()
                headers[header_name] = value
        return headers


# Decorator for protecting individual views
def protect_view(protection_system: Optional[ContentProtectionSystem] = None):
    """Decorator to protect individual views/routes"""
    if protection_system is None:
        protection_system = ContentProtectionSystem()
    
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            # Extract request from args (works for both Flask and Django)
            request = args[0] if args else None
            
            if request:
                # Determine framework and extract info accordingly
                if hasattr(request, 'remote_addr'):  # Flask
                    request_info = {
                        'ip': request.remote_addr,
                        'user_agent': request.headers.get('User-Agent', ''),
                        'path': request.path,
                        'headers': dict(request.headers)
                    }
                elif hasattr(request, 'META'):  # Django
                    request_info = {
                        'ip': request.META.get('REMOTE_ADDR'),
                        'user_agent': request.META.get('HTTP_USER_AGENT', ''),
                        'path': request.path,
                        'headers': {}
                    }
                else:
                    return func(*args, **kwargs)
                
                allowed, reason = protection_system.check_request(request_info)
                
                if not allowed:
                    # Return appropriate error response
                    if hasattr(request, 'remote_addr'):  # Flask
                        from flask import abort
                        abort(403, description=reason)
                    else:  # Django
                        from django.http import HttpResponseForbidden
                        return HttpResponseForbidden(reason)
            
            return func(*args, **kwargs)
        return wrapper
    return decorator


# Robots.txt generator
def generate_robots_txt(allowed_bots: Optional[List[str]] = None,
                        sitemap: Optional[str] = None) -> str:
    """Generate robots.txt content with AI crawler blocking"""
    allowed_bots = allowed_bots or ['Googlebot', 'Bingbot']
    
    lines = [
        '# Robots.txt - AI Training Protection',
        f'# Generated on {datetime.now().isoformat()}',
        "# This site's content is protected from AI training",
        '',
    ]
    
    # Block AI crawlers
    ai_crawlers = ContentProtectionSystem.AI_CRAWLERS
    
    for crawler in ai_crawlers:
        lines.extend([
            f'User-agent: {crawler}',
            'Disallow: /',
            ''
        ])
    
    # Block patterns
    patterns = ['*GPT*', '*bot*', '*crawl*', '*spider*', '*scrape*', '*archive*']
    for pattern in patterns:
        lines.extend([
            f'User-agent: {pattern}',
            'Disallow: /',
            'Crawl-delay: 86400',
            ''
        ])
    
    # Allow specific bots
    if allowed_bots:
        for bot in allowed_bots:
            lines.extend([
                f'User-agent: {bot}',
                'Disallow:',
                'Crawl-delay: 10',
                ''
            ])
    
    # Default rule
    lines.extend([
        'User-agent: *',
        'Disallow: /',
        'Crawl-delay: 86400',
        ''
    ])
    
    if sitemap:
        lines.append(f'Sitemap: {sitemap}')
    
    return '\n'.join(lines)


if __name__ == '__main__':
    # Example usage
    protection = ContentProtectionSystem({
        'rate_limit_window': 900,
        'max_requests_per_window': 100,
        'block_ai_crawlers': True
    })
    
    # Test request
    test_request = {
        'ip': '192.168.1.1',
        'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
        'path': '/api/data',
        'headers': {
            'accept': 'text/html',
            'accept-language': 'en-US'
        }
    }
    
    allowed, reason = protection.check_request(test_request)
    print(f"Request allowed: {allowed}")
    if not allowed:
        print(f"Reason: {reason}")
    
    # Generate robots.txt
    robots = generate_robots_txt(
        allowed_bots=['Googlebot', 'Bingbot'],
        sitemap='https://example.com/sitemap.xml'
    )
    print("\n=== ROBOTS.TXT ===")
    print(robots)
