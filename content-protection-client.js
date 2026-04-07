/**
 * Client-Side Content Protection System
 * Advanced protection against content scraping and unauthorized access
 */

(function() {
    'use strict';

    const ContentProtector = {
        config: {
            // Protection levels
            disableRightClick: true,
            disableTextSelection: true,
            disableCopy: true,
            disablePrint: true,
            disableDevTools: true,
            disableDragDrop: true,
            obfuscateContent: true,
            
            // Advanced protection
            detectAutomation: true,
            honeypotElements: true,
            mouseTracking: true,
            behaviorAnalysis: true,
            
            // Watermarking
            invisibleWatermark: true,
            dynamicWatermark: true,
            
            // Callbacks
            onViolation: null,
            onSuspiciousActivity: null
        },

        // Initialize protection
        init: function(customConfig = {}) {
            Object.assign(this.config, customConfig);
            
            if (this.config.disableRightClick) this.disableRightClick();
            if (this.config.disableTextSelection) this.disableTextSelection();
            if (this.config.disableCopy) this.disableCopyPaste();
            if (this.config.disablePrint) this.disablePrint();
            if (this.config.disableDevTools) this.detectDevTools();
            if (this.config.disableDragDrop) this.disableDragDrop();
            if (this.config.obfuscateContent) this.obfuscateContent();
            if (this.config.detectAutomation) this.detectAutomation();
            if (this.config.honeypotElements) this.createHoneypots();
            if (this.config.mouseTracking) this.trackMouseBehavior();
            if (this.config.behaviorAnalysis) this.analyzeBehavior();
            if (this.config.invisibleWatermark) this.addInvisibleWatermark();
            if (this.config.dynamicWatermark) this.addDynamicWatermark();
            
            this.protectImages();
            this.addCSSProtection();
            this.monitorDOM();
            
            console.log('Content protection initialized');
        },

        // Disable right-click context menu
        disableRightClick: function() {
            document.addEventListener('contextmenu', function(e) {
                e.preventDefault();
                this.reportViolation('right_click');
                return false;
            }.bind(this));
        },

        // Disable text selection
        disableTextSelection: function() {
            // CSS approach
            const style = document.createElement('style');
            style.innerHTML = `
                * {
                    -webkit-user-select: none !important;
                    -moz-user-select: none !important;
                    -ms-user-select: none !important;
                    user-select: none !important;
                }
                input, textarea {
                    -webkit-user-select: text !important;
                    -moz-user-select: text !important;
                    -ms-user-select: text !important;
                    user-select: text !important;
                }
            `;
            document.head.appendChild(style);
            
            // JavaScript approach
            document.addEventListener('selectstart', function(e) {
                if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'TEXTAREA') {
                    e.preventDefault();
                    this.reportViolation('text_selection');
                    return false;
                }
            }.bind(this));
        },

        // Disable copy/paste
        disableCopyPaste: function() {
            const events = ['copy', 'cut', 'paste'];
            events.forEach(event => {
                document.addEventListener(event, function(e) {
                    if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'TEXTAREA') {
                        e.preventDefault();
                        this.reportViolation(event);
                        
                        // Add misleading content to clipboard
                        if (event === 'copy') {
                            e.clipboardData.setData('text/plain', 
                                'Content protected by copyright. Unauthorized copying is prohibited.');
                        }
                        return false;
                    }
                }.bind(this));
            });
            
            // Disable keyboard shortcuts
            document.addEventListener('keydown', function(e) {
                // Ctrl+A, Ctrl+C, Ctrl+X, Ctrl+V
                if (e.ctrlKey && (e.keyCode === 65 || e.keyCode === 67 || 
                    e.keyCode === 88 || e.keyCode === 86)) {
                    if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'TEXTAREA') {
                        e.preventDefault();
                        this.reportViolation('keyboard_shortcut');
                        return false;
                    }
                }
                // F12 (DevTools)
                if (e.keyCode === 123) {
                    e.preventDefault();
                    this.reportViolation('f12_pressed');
                    return false;
                }
                // Ctrl+Shift+I, Ctrl+Shift+J, Ctrl+Shift+C (DevTools)
                if (e.ctrlKey && e.shiftKey && (e.keyCode === 73 || e.keyCode === 74 || e.keyCode === 67)) {
                    e.preventDefault();
                    this.reportViolation('devtools_shortcut');
                    return false;
                }
            }.bind(this));
        },

        // Disable printing
        disablePrint: function() {
            // CSS approach
            const style = document.createElement('style');
            style.innerHTML = `
                @media print {
                    body { display: none !important; }
                }
            `;
            document.head.appendChild(style);
            
            // JavaScript approach
            window.addEventListener('beforeprint', function(e) {
                this.reportViolation('print_attempt');
                document.body.style.display = 'none';
            }.bind(this));
            
            window.addEventListener('afterprint', function(e) {
                document.body.style.display = '';
            });
        },

        // Detect Developer Tools
        detectDevTools: function() {
            let devtools = { open: false, orientation: null };
            const threshold = 160;
            
            setInterval(function() {
                if (window.outerHeight - window.innerHeight > threshold || 
                    window.outerWidth - window.innerWidth > threshold) {
                    if (!devtools.open) {
                        devtools.open = true;
                        this.reportViolation('devtools_opened');
                        this.handleDevToolsOpen();
                    }
                } else {
                    devtools.open = false;
                }
            }.bind(this), 500);
            
            // Console detection
            const element = new Image();
            Object.defineProperty(element, 'id', {
                get: function() {
                    this.reportViolation('console_opened');
                    this.handleDevToolsOpen();
                }.bind(this)
            });
            
            console.log('%c', element);
        },

        // Handle DevTools detection
        handleDevToolsOpen: function() {
            // Clear content
            document.body.innerHTML = `
                <div style="display: flex; justify-content: center; align-items: center; 
                     height: 100vh; font-family: Arial; text-align: center;">
                    <div>
                        <h1>Developer Tools Detected</h1>
                        <p>Content protection is active. Access denied.</p>
                        <p>This incident has been logged.</p>
                    </div>
                </div>
            `;
        },

        // Disable drag and drop
        disableDragDrop: function() {
            document.addEventListener('dragstart', function(e) {
                e.preventDefault();
                this.reportViolation('drag_attempt');
                return false;
            }.bind(this));
            
            document.addEventListener('drop', function(e) {
                e.preventDefault();
                return false;
            });
        },

        // Content obfuscation
        obfuscateContent: function() {
            // Replace text nodes with canvas elements (harder to scrape)
            const textNodes = this.getTextNodes();
            textNodes.forEach(node => {
                if (node.nodeValue.trim().length > 20) {
                    this.replaceTextWithCanvas(node);
                }
            });
        },

        // Get all text nodes
        getTextNodes: function() {
            const walker = document.createTreeWalker(
                document.body,
                NodeFilter.SHOW_TEXT,
                {
                    acceptNode: function(node) {
                        const parent = node.parentElement;
                        if (parent && (parent.tagName === 'SCRIPT' || 
                            parent.tagName === 'STYLE' || 
                            parent.tagName === 'INPUT' || 
                            parent.tagName === 'TEXTAREA')) {
                            return NodeFilter.FILTER_REJECT;
                        }
                        return NodeFilter.FILTER_ACCEPT;
                    }
                }
            );
            
            const nodes = [];
            let node;
            while (node = walker.nextNode()) {
                nodes.push(node);
            }
            return nodes;
        },

        // Replace text with canvas (example implementation)
        replaceTextWithCanvas: function(textNode) {
            // This is a simplified example - in production, you'd want more sophisticated rendering
            const text = textNode.nodeValue;
            const parent = textNode.parentElement;
            
            if (parent && Math.random() > 0.8) { // Only obfuscate some content
                const span = document.createElement('span');
                span.setAttribute('data-protected', 'true');
                span.style.cssText = 'display: inline-block; position: relative;';
                
                // Add invisible characters to break scrapers
                const obfuscated = text.split('').map((char, i) => {
                    if (i % 3 === 0) {
                        return char + '\u200B'; // Zero-width space
                    }
                    return char;
                }).join('');
                
                span.textContent = obfuscated;
                parent.replaceChild(span, textNode);
            }
        },

        // Detect automation tools
        detectAutomation: function() {
            // Check for headless browser indicators
            const tests = {
                webdriver: navigator.webdriver,
                headless: /HeadlessChrome/.test(navigator.userAgent),
                phantom: window.callPhantom || window._phantom,
                nightmare: window.__nightmare,
                selenium: window.document.documentElement.getAttribute('webdriver'),
                puppeteer: navigator.userAgent.includes('Puppeteer')
            };
            
            for (const [tool, detected] of Object.entries(tests)) {
                if (detected) {
                    this.reportViolation(`automation_${tool}`);
                    this.handleAutomationDetected();
                    break;
                }
            }
        },

        // Handle automation detection
        handleAutomationDetected: function() {
            document.body.innerHTML = '<h1>Automated access detected and blocked</h1>';
        },

        // Create honeypot elements
        createHoneypots: function() {
            // Create invisible elements that only bots would interact with
            const honeypot = document.createElement('div');
            honeypot.style.cssText = 'position: absolute; left: -9999px; top: -9999px;';
            honeypot.innerHTML = `
                <a href="/trap" id="honeypot-link">Click here</a>
                <input type="text" id="honeypot-input" name="email_confirm" />
            `;
            document.body.appendChild(honeypot);
            
            // Monitor honeypot interactions
            honeypot.addEventListener('click', function() {
                this.reportViolation('honeypot_triggered');
            }.bind(this));
            
            document.getElementById('honeypot-input')?.addEventListener('input', function() {
                this.reportViolation('honeypot_filled');
            }.bind(this));
        },

        // Track mouse behavior
        trackMouseBehavior: function() {
            let mouseData = {
                movements: [],
                clicks: [],
                lastMove: Date.now()
            };
            
            document.addEventListener('mousemove', function(e) {
                const now = Date.now();
                const timeDiff = now - mouseData.lastMove;
                
                // Detect inhuman mouse movement patterns
                if (timeDiff < 10) { // Too fast for human
                    this.reportViolation('suspicious_mouse_speed');
                }
                
                mouseData.movements.push({
                    x: e.clientX,
                    y: e.clientY,
                    time: now
                });
                
                mouseData.lastMove = now;
                
                // Keep only recent data
                if (mouseData.movements.length > 100) {
                    mouseData.movements.shift();
                }
            }.bind(this));
        },

        // Behavior analysis
        analyzeBehavior: function() {
            let behavior = {
                scrolls: 0,
                clicks: 0,
                keypresses: 0,
                startTime: Date.now()
            };
            
            // Monitor various interactions
            document.addEventListener('scroll', () => behavior.scrolls++);
            document.addEventListener('click', () => behavior.clicks++);
            document.addEventListener('keypress', () => behavior.keypresses++);
            
            // Analyze behavior periodically
            setInterval(function() {
                const timeElapsed = (Date.now() - behavior.startTime) / 1000; // seconds
                
                // Check for bot-like behavior
                if (timeElapsed > 10) {
                    if (behavior.scrolls === 0 && behavior.clicks === 0) {
                        this.reportViolation('no_interaction');
                    }
                    
                    // Reset counters
                    behavior = {
                        scrolls: 0,
                        clicks: 0,
                        keypresses: 0,
                        startTime: Date.now()
                    };
                }
            }.bind(this), 30000); // Check every 30 seconds
        },

        // Add invisible watermark
        addInvisibleWatermark: function() {
            const watermark = document.createElement('div');
            watermark.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                pointer-events: none;
                z-index: 99999;
                opacity: 0.005;
                font-size: 20px;
                color: black;
                transform: rotate(-45deg);
                display: flex;
                align-items: center;
                justify-content: center;
            `;
            watermark.textContent = '© Protected Content - ' + window.location.hostname;
            document.body.appendChild(watermark);
        },

        // Add dynamic watermark
        addDynamicWatermark: function() {
            setInterval(function() {
                // Add random invisible Unicode characters to content
                const elements = document.querySelectorAll('p, div, span');
                elements.forEach(el => {
                    if (!el.getAttribute('data-watermarked') && el.textContent.length > 50) {
                        el.setAttribute('data-watermarked', 'true');
                        el.innerHTML = el.innerHTML + '\u200D'; // Zero-width joiner
                    }
                });
            }, 5000);
        },

        // Protect images
        protectImages: function() {
            const images = document.querySelectorAll('img');
            images.forEach(img => {
                // Disable drag
                img.draggable = false;
                
                // Disable right-click
                img.addEventListener('contextmenu', e => e.preventDefault());
                
                // Add overlay
                if (!img.parentElement.classList.contains('protected-img-wrapper')) {
                    const wrapper = document.createElement('div');
                    wrapper.className = 'protected-img-wrapper';
                    wrapper.style.cssText = 'position: relative; display: inline-block;';
                    
                    const overlay = document.createElement('div');
                    overlay.style.cssText = `
                        position: absolute;
                        top: 0;
                        left: 0;
                        width: 100%;
                        height: 100%;
                        z-index: 1;
                        background: transparent;
                    `;
                    
                    img.parentNode.insertBefore(wrapper, img);
                    wrapper.appendChild(img);
                    wrapper.appendChild(overlay);
                }
            });
        },

        // Add CSS protection
        addCSSProtection: function() {
            const style = document.createElement('style');
            style.innerHTML = `
                /* Disable highlighting */
                ::selection { background: transparent; }
                ::-moz-selection { background: transparent; }
                
                /* Protect images */
                img {
                    pointer-events: none;
                    -webkit-touch-callout: none;
                }
                
                /* Hide content when printing */
                @media print {
                    body * { display: none !important; }
                    body:after { 
                        content: "Printing is disabled for copyright protection."; 
                        display: block !important;
                        font-size: 20px;
                        text-align: center;
                        margin-top: 50px;
                    }
                }
            `;
            document.head.appendChild(style);
        },

        // Monitor DOM changes
        monitorDOM: function() {
            const observer = new MutationObserver(function(mutations) {
                mutations.forEach(function(mutation) {
                    // Check for suspicious DOM manipulation
                    if (mutation.type === 'childList' && mutation.addedNodes.length > 10) {
                        this.reportViolation('suspicious_dom_manipulation');
                    }
                }.bind(this));
            }.bind(this));
            
            observer.observe(document.body, {
                childList: true,
                subtree: true,
                attributes: true
            });
        },

        // Report violations
        reportViolation: function(type) {
            console.warn('Protection violation:', type);
            
            // Send to server
            if (typeof fetch !== 'undefined') {
                fetch('/api/security/violation', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        type: type,
                        timestamp: new Date().toISOString(),
                        url: window.location.href,
                        userAgent: navigator.userAgent
                    })
                }).catch(() => {}); // Fail silently
            }
            
            // Call custom callback
            if (this.config.onViolation) {
                this.config.onViolation(type);
            }
        }
    };

    // Auto-initialize on DOM ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => ContentProtector.init());
    } else {
        ContentProtector.init();
    }

    // Expose to global scope for configuration
    window.ContentProtector = ContentProtector;

})();
