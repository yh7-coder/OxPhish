document.addEventListener('DOMContentLoaded', function() {
    const urlInput = document.getElementById('url-input');
    const scanButton = document.getElementById('scan-button');
    const backButton = document.getElementById('back-button');
    const retryButton = document.getElementById('retry-button');
    
    const heroSection = document.getElementById('hero-section');
    const scanningSection = document.getElementById('scanning-section');
    const resultSection = document.getElementById('result-section');
    const errorSection = document.getElementById('error-section');
    const featuresSection = document.getElementById('features-section');
    
    const scanningStatus = document.getElementById('scanning-status');
    const scanningProgressBar = document.getElementById('scanning-progress-bar');
    
    let currentResult = null;

    function showSection(section) {
        [heroSection, scanningSection, resultSection, errorSection].forEach(s => {
            s.classList.add('hidden');
        });
        section.classList.remove('hidden');
        
        if (section === heroSection) {
            featuresSection.classList.remove('hidden');
        } else {
            featuresSection.classList.add('hidden');
        }
    }

    function resetToHome() {
        urlInput.value = '';
        currentResult = null;
        showSection(heroSection);
    }

    async function scanUrl(url) {
        showSection(scanningSection);
        
        const statuses = [
            'Validating URL format...',
            'Resolving DNS records...',
            'Checking domain intelligence...',
            'Detecting brand impersonation...',
            'Analyzing page content...',
            'Calculating risk score...',
            'Building verdict...'
        ];
        
        let statusIndex = 0;
        let progress = 0;
        
        const progressInterval = setInterval(() => {
            progress = Math.min(progress + 5, 90);
            scanningProgressBar.style.width = progress + '%';
            
            if (statusIndex < statuses.length - 1 && Math.random() > 0.6) {
                statusIndex++;
                scanningStatus.textContent = statuses[statusIndex];
            }
        }, 200);

        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ url: url })
            });

            clearInterval(progressInterval);
            scanningProgressBar.style.width = '100%';

            if (!response.ok) {
                const errorData = await response.json();
                throw new Error(errorData.detail?.error || errorData.detail || 'Scan failed');
            }

            const result = await response.json();
            currentResult = result;
            
            setTimeout(() => {
                displayResult(result);
            }, 500);

        } catch (error) {
            clearInterval(progressInterval);
            showError(error.message);
        }
    }

    function displayResult(result) {
        document.getElementById('result-url').textContent = result.url;
        
        drawRiskGauge(result.risk_score, result.verdict);
        
        const riskScoreValue = document.getElementById('risk-score-value');
        animateNumber(riskScoreValue, 0, result.risk_score, 1000);
        
        const verdictBadge = document.getElementById('verdict-badge');
        const verdictText = document.getElementById('verdict-text');
        verdictText.textContent = result.verdict;
        
        verdictBadge.className = 'verdict-badge';
        if (result.verdict === 'Safe') {
            verdictBadge.classList.add('verdict-safe');
        } else if (result.verdict === 'Suspicious') {
            verdictBadge.classList.add('verdict-suspicious');
        } else if (result.verdict === 'High Risk') {
            verdictBadge.classList.add('verdict-high-risk');
        } else {
            verdictBadge.classList.add('verdict-phishing');
        }
        
        document.getElementById('confidence-text').textContent = result.confidence;
        
        displaySignals(result.signals);
        displayIndicators(result.indicators, result.verdict);
        displayRecommendation(result.recommendation, result.verdict);
        
        document.getElementById('scan-duration').textContent = 
            `Scan completed in ${result.scan_duration_ms}ms`;
        
        showSection(resultSection);
    }

    function drawRiskGauge(score, verdict) {
        const canvas = document.getElementById('risk-gauge');
        const ctx = canvas.getContext('2d');
        const centerX = canvas.width / 2;
        const centerY = canvas.height / 2;
        const radius = 80;
        const lineWidth = 12;
        
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        
        ctx.beginPath();
        ctx.arc(centerX, centerY, radius, 0.75 * Math.PI, 2.25 * Math.PI);
        ctx.strokeStyle = '#1a1f2e';
        ctx.lineWidth = lineWidth;
        ctx.lineCap = 'round';
        ctx.stroke();
        
        let color;
        if (verdict === 'Safe') {
            color = '#10b981';
        } else if (verdict === 'Suspicious') {
            color = '#f59e0b';
        } else if (verdict === 'High Risk') {
            color = '#f97316';
        } else {
            color = '#ef4444';
        }
        
        const scoreAngle = 0.75 * Math.PI + (score / 100) * 1.5 * Math.PI;
        
        const gradient = ctx.createLinearGradient(
            centerX - radius, centerY,
            centerX + radius, centerY
        );
        gradient.addColorStop(0, '#3b82f6');
        gradient.addColorStop(1, color);
        
        ctx.beginPath();
        ctx.arc(centerX, centerY, radius, 0.75 * Math.PI, scoreAngle);
        ctx.strokeStyle = gradient;
        ctx.lineWidth = lineWidth;
        ctx.lineCap = 'round';
        ctx.stroke();
        
        document.getElementById('risk-score-value').style.color = color;
    }

    function animateNumber(element, start, end, duration) {
        const startTime = performance.now();
        
        function update(currentTime) {
            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);
            
            const eased = 1 - Math.pow(1 - progress, 3);
            const current = Math.round(start + (end - start) * eased);
            
            element.textContent = current;
            
            if (progress < 1) {
                requestAnimationFrame(update);
            }
        }
        
        requestAnimationFrame(update);
    }

    function displaySignals(signals) {
        const grid = document.getElementById('signals-grid');
        grid.innerHTML = '';
        
        const signalItems = [
            { 
                label: 'Domain Age', 
                value: signals.domain_age_days !== null ? `${signals.domain_age_days} days` : 'Unknown',
                type: signals.domain_age_days !== null && signals.domain_age_days < 30 ? 'warning' : 'neutral'
            },
            { 
                label: 'TLD Reputation', 
                value: signals.tld_reputation,
                type: signals.tld_reputation.includes('High Risk') ? 'negative' : 
                      signals.tld_reputation.includes('Suspicious') ? 'warning' :
                      signals.tld_reputation.includes('Trusted') ? 'positive' : 'neutral'
            },
            { 
                label: 'Brand Impersonation', 
                value: signals.brand_impersonation || 'None detected',
                type: signals.brand_impersonation ? 'negative' : 'positive'
            },
            { 
                label: 'Login Form', 
                value: signals.login_form_detected ? 'Detected' : 'Not found',
                type: signals.login_form_detected ? 'warning' : 'neutral'
            },
            { 
                label: 'Homoglyph Attack', 
                value: signals.homoglyph_detected ? 'Detected' : 'None',
                type: signals.homoglyph_detected ? 'negative' : 'positive'
            },
            { 
                label: 'Suspicious Keywords', 
                value: signals.suspicious_keywords ? 'Found' : 'None',
                type: signals.suspicious_keywords ? 'warning' : 'neutral'
            },
            { 
                label: 'DNS Resolution', 
                value: signals.dns_exists ? 'Valid' : 'Failed',
                type: signals.dns_exists ? 'positive' : 'negative'
            },
        ];
        
        signalItems.forEach(item => {
            const div = document.createElement('div');
            div.className = 'signal-item';
            div.innerHTML = `
                <span class="signal-label">${item.label}</span>
                <span class="signal-value signal-${item.type}">${item.value}</span>
            `;
            grid.appendChild(div);
        });
    }

    function displayIndicators(indicators, verdict) {
        const list = document.getElementById('indicators-list');
        list.innerHTML = '';
        
        indicators.forEach(indicator => {
            const li = document.createElement('li');
            li.className = 'indicator-item';
            
            let iconClass = 'indicator-warning';
            let iconSvg = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';
            
            if (indicator.includes('No significant') || indicator.includes('appears to be legitimate')) {
                iconClass = 'indicator-safe';
                iconSvg = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';
            } else if (verdict === 'Phishing Likely' || indicator.includes('impersonation') || indicator.includes('Homoglyph')) {
                iconClass = 'indicator-danger';
                iconSvg = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
            }
            
            li.innerHTML = `
                <span class="indicator-icon ${iconClass}">${iconSvg}</span>
                <span>${indicator}</span>
            `;
            list.appendChild(li);
        });
    }

    function displayRecommendation(recommendation, verdict) {
        const card = document.getElementById('recommendation-card');
        document.getElementById('recommendation-text').textContent = recommendation;
        
        card.className = 'recommendation-card';
        if (verdict === 'Safe') {
            card.classList.add('safe');
        } else if (verdict === 'Phishing Likely' || verdict === 'High Risk') {
            card.classList.add('danger');
        }
    }

    function showError(message) {
        document.getElementById('error-message').textContent = message;
        showSection(errorSection);
    }

    scanButton.addEventListener('click', function() {
        const url = urlInput.value.trim();
        if (url) {
            scanUrl(url);
        }
    });

    urlInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            const url = urlInput.value.trim();
            if (url) {
                scanUrl(url);
            }
        }
    });

    backButton.addEventListener('click', resetToHome);
    retryButton.addEventListener('click', resetToHome);
});
