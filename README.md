# Content Protection System

A comprehensive multi-layer protection system to prevent AI crawlers from scraping website content and using it for training purposes.

## 🛡️ Features

### Server-Side Protection
- **AI Crawler Blocking**: Identifies and blocks known AI training bots
- **Rate Limiting**: Prevents rapid automated requests
- **IP Blacklisting**: Auto-blocks suspicious IPs
- **Session Tracking**: Monitors behavior patterns
- **Honeypot Traps**: Catches and blocks bots
- **Header Security**: Adds protective HTTP headers

### Client-Side Protection
- **Copy/Paste Prevention**: Disables text selection and copying
- **Right-Click Blocking**: Prevents context menu access
- **DevTools Detection**: Blocks access when developer tools are opened
- **Print Protection**: Prevents printing of content
- **Image Protection**: Prevents image downloading
- **Behavior Analysis**: Detects bot-like interactions
- **Content Obfuscation**: Makes scraping difficult

### Configuration Files
- **robots.txt Generator**: Creates comprehensive bot blocking rules
- **.htaccess Rules**: Apache server configuration
- **nginx Configuration**: Nginx server rules

## 📦 Files Included

1. **content-protection-middleware.js** - Node.js/Express middleware
2. **content-protection-python.py** - Python implementation for Flask/Django
3. **content-protection-client.js** - Client-side JavaScript protection
4. **robots-generator.js** - Generates robots.txt with AI blocking
5. **protection-demo.html** - Example implementation
6. **README.md** - This documentation

## 🚀 Quick Start

### Node.js/Express Implementation

```javascript
const ContentProtectionSystem = require('./content-protection-middleware');

// Initialize protection
const protection = new ContentProtectionSystem({
    rate_limit_window: 900, // 15 minutes
    max_requests_per_window: 100,
    block_ai_crawlers: true,
    enable_honeypot: true
});

// Apply middleware
app.use(protection.getRateLimiter());
app.use(protection.protect());
app.use(protection.honeypot());

// Optional: Add content obfuscation
app.use(protection.obfuscateContent());

// Clean up sessions periodically
setInterval(() => {
    protection.cleanupSessions();
}, 1800000); // Every 30 minutes
```

### Python/Flask Implementation

```python
from flask import Flask
from content_protection_python import ContentProtectionSystem, flask_protection_middleware

app = Flask(__name__)

# Initialize protection
protection = ContentProtectionSystem({
    'rate_limit_window': 900,
    'max_requests_per_window': 100,
    'block_ai_crawlers': True
})

# Apply middleware
@app.before_request
def before_request():
    return flask_protection_middleware(protection)()

# Protected route example
@app.route('/api/data')
@protect_view(protection)
def protected_endpoint():
    return {'data': 'This is protected content'}
```

### Python/Django Implementation

```python
# In settings.py
MIDDLEWARE = [
    # ... other middleware
    'your_app.middleware.DjangoProtectionMiddleware',
]

# In your views
from content_protection_python import protect_view, ContentProtectionSystem

protection = ContentProtectionSystem()

@protect_view(protection)
def protected_view(request):
    return HttpResponse("Protected content")
```

### Client-Side Implementation

```html
<!-- In your HTML head -->
<meta name="robots" content="noai, noimageai, noimageindex">

<!-- Before closing body tag -->
<script src="content-protection-client.js"></script>
<script>
    ContentProtector.init({
        disableRightClick: true,
        disableTextSelection: true,
        disableCopy: true,
        disableDevTools: true,
        detectAutomation: true,
        honeypotElements: true
    });
</script>
```

## 🤖 Blocked AI Crawlers

The system blocks the following AI-related crawlers by default:

- **OpenAI**: GPTBot, ChatGPT-User
- **Anthropic**: anthropic-ai, Claude-Web
- **Google**: Google-Extended (AI training)
- **Meta**: FacebookBot
- **Common Crawl**: CCBot
- **Others**: Diffbot, Bytespider, PerplexityBot, and more

## 📝 Generating robots.txt

```javascript
const RobotsTxtGenerator = require('./robots-generator');

const generator = new RobotsTxtGenerator({
    sitemap: 'https://yoursite.com/sitemap.xml',
    allowedBots: ['Googlebot', 'Bingbot'],
    blockedPaths: ['/api/', '/admin/']
});

// Generate and save robots.txt
const robotsTxt = generator.generate();
fs.writeFileSync('robots.txt', robotsTxt);

// Generate .htaccess
const htaccess = generator.generateHtaccess();
fs.writeFileSync('.htaccess', htaccess);

// Generate nginx config
const nginxConfig = generator.generateNginxConfig();
```

## 🔧 Configuration Options

### Server-Side Options

```javascript
{
    // Rate limiting
    windowMs: 900000,           // Time window in ms
    maxRequests: 100,           // Max requests per window
    
    // Bot detection
    blockKnownBots: true,       // Block AI crawlers
    allowedBots: [],            // Whitelist specific bots
    
    // Security
    requireAuth: false,         // Require authentication
    obfuscateContent: false,    // Obfuscate HTML content
    
    // Tracking
    trackSessions: true,        // Track user sessions
    enableHoneypot: true,       // Enable honeypot traps
    
    // Auto-blocking
    autoBlacklistThreshold: 5  // Violations before auto-block
}
```

### Client-Side Options

```javascript
{
    disableRightClick: true,
    disableTextSelection: true,
    disableCopy: true,
    disablePrint: true,
    disableDevTools: true,
    disableDragDrop: true,
    obfuscateContent: true,
    detectAutomation: true,
    honeypotElements: true,
    mouseTracking: true,
    behaviorAnalysis: true,
    invisibleWatermark: true,
    dynamicWatermark: true,
    
    // Callbacks
    onViolation: function(type) {},
    onSuspiciousActivity: function(activity) {}
}
```

## 📊 Monitoring & Statistics

Get protection statistics:

```javascript
// Node.js
const stats = protection.getStats();
console.log(stats);
// Output: { activeSessions: 42, blacklistedIPs: 5, suspiciousIPs: 12 }

# Python
stats = protection.get_stats()
print(stats)
```

## 🔒 Security Headers

The system automatically adds these security headers:

```
X-Robots-Tag: noai, noimageai
X-Content-Protection: active
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Cache-Control: private, no-cache, no-store, must-revalidate
```

## ⚠️ Important Considerations

1. **User Experience**: Some protections may affect legitimate users (e.g., disabling copy/paste)
2. **Accessibility**: Consider users who rely on assistive technologies
3. **SEO Impact**: Ensure legitimate search engines can still crawl your content
4. **Legal Compliance**: Add clear terms of service and robots.txt
5. **Performance**: Monitor server load with rate limiting enabled
6. **False Positives**: Regularly review blacklisted IPs for false positives

## 📚 Best Practices

1. **Layer Your Protection**: Use both server-side and client-side measures
2. **Monitor Activity**: Regularly check logs for suspicious patterns
3. **Update Regularly**: Keep the AI crawler list updated
4. **Test Thoroughly**: Ensure protection doesn't break functionality
5. **Document Policies**: Clearly state your content protection policies
6. **Respect robots.txt**: Ensure your robots.txt is comprehensive
7. **Use HTTPS**: Always serve protected content over HTTPS
8. **Regular Audits**: Periodically test your protection measures

## 🛠️ Troubleshooting

### Protection Not Working
- Verify middleware is properly initialized
- Check that scripts are loading correctly
- Ensure headers are being set

### High False Positive Rate
- Adjust rate limiting thresholds
- Review suspicious pattern detection
- Whitelist known good IPs

### Performance Issues
- Implement caching for rate limiting
- Use CDN for static assets
- Optimize session cleanup intervals

## 📄 License & Legal

This protection system helps enforce your copyright and content policies. However:

- Always include clear Terms of Service
- Add copyright notices to your content
- Consider GDPR/privacy law compliance
- Respect legitimate user rights
- Follow platform-specific guidelines

## 🤝 Contributing

Contributions are welcome! Please:
1. Test your changes thoroughly
2. Document new features
3. Follow existing code style
4. Add to the blocked crawler list as needed

## 📞 Support

For issues or questions:
- Check the troubleshooting section
- Review configuration options
- Test with the demo page
- Monitor server logs

---

**Remember**: This system provides technical protection, but legal measures (Terms of Service, Copyright notices) are equally important for comprehensive content protection.
