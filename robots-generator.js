/**
 * Robots.txt Generator
 * Creates comprehensive robots.txt to prevent AI crawling
 */

class RobotsTxtGenerator {
    constructor(config = {}) {
        this.config = {
            sitemap: config.sitemap || null,
            crawlDelay: config.crawlDelay || 10,
            allowedBots: config.allowedBots || ['Googlebot', 'Bingbot'],
            blockedPaths: config.blockedPaths || [],
            customRules: config.customRules || []
        };
    }

    /**
     * Generate robots.txt content
     */
    generate() {
        const lines = [];
        
        // Header
        lines.push('# Robots.txt - AI Training Protection');
        lines.push('# Generated on ' + new Date().toISOString());
        lines.push('# This site\'s content is protected from AI training');
        lines.push('');
        
        // Block AI crawlers explicitly
        const aiCrawlers = [
            'GPTBot',           // OpenAI
            'ChatGPT-User',     // OpenAI ChatGPT
            'CCBot',            // Common Crawl
            'anthropic-ai',     // Anthropic
            'Claude-Web',       // Anthropic Claude
            'Google-Extended',  // Google AI training
            'FacebookBot',      // Meta AI
            'Diffbot',          // Diffbot
            'Bytespider',       // ByteDance
            'Applebot-Extended', // Apple AI
            'PerplexityBot',    // Perplexity AI
            'YouBot',           // You.com
            'Amazonbot',        // Amazon
            'SemrushBot',       // SEMrush
            'AhrefsBot',        // Ahrefs
            'DataForSeoBot',    // DataForSEO
            'MJ12bot',          // Majestic
            'DotBot',           // Moz
            'PetalBot',         // Huawei
            'Baiduspider',      // Baidu
            'Sogou',            // Sogou
            'YandexBot',        // Yandex (partial)
            'facebookexternalhit', // Facebook
            'LinkedInBot',      // LinkedIn
            'WhatsApp',         // WhatsApp
            'Slackbot',         // Slack
            'TwitterBot',       // Twitter
            'TelegramBot',      // Telegram
            'DiscordBot',       // Discord
            'Scrapy',           // Scrapy framework
            'curl',             // curl requests
            'wget',             // wget requests
            'python-requests',  // Python requests
            'node-fetch',       // Node.js fetch
            'Java',             // Java clients
            'Ruby',             // Ruby clients
            'Go-http-client',   // Go clients
            'PHP',              // PHP clients
            'Postman',          // Postman
            'insomnia',         // Insomnia
            'HTTPie'            // HTTPie
        ];
        
        // Block each AI crawler
        aiCrawlers.forEach(bot => {
            lines.push(`# Block ${bot}`);
            lines.push(`User-agent: ${bot}`);
            lines.push('Disallow: /');
            lines.push('');
        });
        
        // Block by partial matches (more aggressive)
        lines.push('# Block partial matches for AI/ML crawlers');
        lines.push('User-agent: *GPT*');
        lines.push('Disallow: /');
        lines.push('');
        
        lines.push('User-agent: *bot*');
        lines.push('Disallow: /');
        lines.push('Crawl-delay: 86400');
        lines.push('');
        
        lines.push('User-agent: *crawl*');
        lines.push('Disallow: /');
        lines.push('Crawl-delay: 86400');
        lines.push('');
        
        lines.push('User-agent: *spider*');
        lines.push('Disallow: /');
        lines.push('Crawl-delay: 86400');
        lines.push('');
        
        lines.push('User-agent: *scrape*');
        lines.push('Disallow: /');
        lines.push('');
        
        lines.push('User-agent: *archive*');
        lines.push('Disallow: /');
        lines.push('');
        
        // Allow specific good bots
        if (this.config.allowedBots.length > 0) {
            lines.push('# Allow specific search engines');
            this.config.allowedBots.forEach(bot => {
                lines.push(`User-agent: ${bot}`);
                lines.push('Disallow:');
                lines.push(`Crawl-delay: ${this.config.crawlDelay}`);
                if (this.config.blockedPaths.length > 0) {
                    this.config.blockedPaths.forEach(path => {
                        lines.push(`Disallow: ${path}`);
                    });
                }
                lines.push('');
            });
        }
        
        // Default rule for all others
        lines.push('# Default rule - block all others');
        lines.push('User-agent: *');
        lines.push('Disallow: /');
        lines.push('Crawl-delay: 86400');
        lines.push('');
        
        // Add custom rules
        if (this.config.customRules.length > 0) {
            lines.push('# Custom rules');
            this.config.customRules.forEach(rule => {
                lines.push(rule);
            });
            lines.push('');
        }
        
        // Add sitemap if provided
        if (this.config.sitemap) {
            lines.push(`Sitemap: ${this.config.sitemap}`);
        }
        
        return lines.join('\n');
    }

    /**
     * Generate .htaccess rules for Apache servers
     */
    generateHtaccess() {
        const lines = [];
        
        lines.push('# AI Crawler Protection Rules');
        lines.push('# Block AI crawlers via .htaccess');
        lines.push('');
        
        lines.push('# Enable rewrite engine');
        lines.push('RewriteEngine On');
        lines.push('');
        
        lines.push('# Block AI crawlers by User-Agent');
        lines.push('RewriteCond %{HTTP_USER_AGENT} (GPTBot|ChatGPT|CCBot|anthropic|Claude|Diffbot|FacebookBot|Bytespider|PerplexityBot) [NC,OR]');
        lines.push('RewriteCond %{HTTP_USER_AGENT} (Scrapy|python-requests|curl|wget|libwww|httpunit|nutch) [NC,OR]');
        lines.push('RewriteCond %{HTTP_USER_AGENT} (SemrushBot|AhrefsBot|MJ12bot|DotBot|DataForSeoBot) [NC]');
        lines.push('RewriteRule .* - [F,L]');
        lines.push('');
        
        lines.push('# Block empty User-Agent');
        lines.push('RewriteCond %{HTTP_USER_AGENT} ^$');
        lines.push('RewriteRule .* - [F,L]');
        lines.push('');
        
        lines.push('# Rate limiting for aggressive crawlers');
        lines.push('<IfModule mod_ratelimit.c>');
        lines.push('    SetOutputFilter RATE_LIMIT');
        lines.push('    SetEnv rate-limit 50');
        lines.push('</IfModule>');
        lines.push('');
        
        lines.push('# Prevent hotlinking');
        lines.push('RewriteCond %{HTTP_REFERER} !^$');
        lines.push('RewriteCond %{HTTP_REFERER} !^https?://(www\\.)?yourdomain\\.com [NC]');
        lines.push('RewriteRule \\.(jpg|jpeg|png|gif|svg|pdf|doc|docx)$ - [F,L]');
        
        return lines.join('\n');
    }

    /**
     * Generate nginx configuration
     */
    generateNginxConfig() {
        const lines = [];
        
        lines.push('# AI Crawler Protection for Nginx');
        lines.push('');
        
        lines.push('# Block AI crawlers by User-Agent');
        lines.push('if ($http_user_agent ~* (GPTBot|ChatGPT|CCBot|anthropic|Claude|Diffbot|FacebookBot|Bytespider|PerplexityBot)) {');
        lines.push('    return 403;');
        lines.push('}');
        lines.push('');
        
        lines.push('# Block scrapers and automated tools');
        lines.push('if ($http_user_agent ~* (Scrapy|python-requests|curl|wget|libwww|httpunit|nutch)) {');
        lines.push('    return 403;');
        lines.push('}');
        lines.push('');
        
        lines.push('# Block empty User-Agent');
        lines.push('if ($http_user_agent = "") {');
        lines.push('    return 403;');
        lines.push('}');
        lines.push('');
        
        lines.push('# Rate limiting');
        lines.push('limit_req_zone $binary_remote_addr zone=aiprotect:10m rate=10r/s;');
        lines.push('limit_req zone=aiprotect burst=20 nodelay;');
        lines.push('');
        
        lines.push('# Add security headers');
        lines.push('add_header X-Robots-Tag "noai, noimageai" always;');
        lines.push('add_header X-Content-Protection "active" always;');
        
        return lines.join('\n');
    }
}

module.exports = RobotsTxtGenerator;

// Example usage
if (require.main === module) {
    const generator = new RobotsTxtGenerator({
        sitemap: 'https://example.com/sitemap.xml',
        crawlDelay: 10,
        allowedBots: ['Googlebot', 'Bingbot'],
        blockedPaths: ['/api/', '/admin/', '/private/']
    });
    
    console.log('=== ROBOTS.TXT ===');
    console.log(generator.generate());
    console.log('\n=== .HTACCESS ===');
    console.log(generator.generateHtaccess());
    console.log('\n=== NGINX CONFIG ===');
    console.log(generator.generateNginxConfig());
}
