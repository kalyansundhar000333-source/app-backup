// ===== Form Submission Handler =====
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('loginForm');
    if (form) {
        form.addEventListener('submit', function(e) {
            e.preventDefault();
            
            // Show loading state
            const submitBtn = form.querySelector('.btn-submit');
            const originalText = submitBtn.textContent;
            submitBtn.disabled = true;
            submitBtn.textContent = '⏳ Scanning...';
            
            // Submit form with AJAX to intercept response
            const formData = new FormData(form);
            fetch('/', {
                method: 'POST',
                body: formData
            })
            .then(response => {
                // Check for 403 forbidden (threat detected)
                if (response.status === 403) {
                    return response.json().then(data => {
                        throw new Error(data.alert || 'Security threat detected!');
                    });
                }
                if (!response.ok) {
                    throw new Error(`HTTP Error: ${response.status}`);
                }
                return response.text();
            })
            .then(() => {
                // Success - redirect to dashboard
                showAlert('✅ All inputs verified safe!', 'success');
                setTimeout(() => {
                    window.location.href = '/admin';
                }, 1000);
            })
            .catch(error => {
                // Show threat alert
                showAlert('🚨 ' + error.message, 'danger');
                submitBtn.disabled = false;
                submitBtn.textContent = originalText;
            });
        });
    }
});

// ===== Alert System =====
function showAlert(message, type = 'danger') {
    const alertEl = document.getElementById('alert');
    if (!alertEl) return;
    
    alertEl.innerHTML = message;
    alertEl.className = 'popup show alert-' + type;
    
    // Auto-hide after 5 seconds
    setTimeout(() => {
        alertEl.classList.remove('show');
    }, 5000);
}

// ===== Threat Flow Animation =====
function animateFlow(steps) {
    const flowEl = document.getElementById('threatFlow');
    if (!flowEl) return;
    
    flowEl.style.opacity = '1';
    flowEl.innerHTML = `
        <div style="text-align: center; font-size: 0.9em; color: #00bfff;">
            ${steps}
        </div>
    `;
    
    setTimeout(() => {
        flowEl.style.opacity = '0';
    }, 3000);
}

// ===== Real-time Input Validation =====
document.addEventListener('input', function(e) {
    if (e.target.name === 'username' && e.target.value.length > 0) {
        // Optional: Add real-time validation here
        e.target.style.borderColor = '#00bfff';
    }
});

// ===== Keyboard Shortcuts =====
document.addEventListener('keydown', function(e) {
    // S key to submit form
    if ((e.ctrlKey || e.metaKey) && e.key === 's') {
        e.preventDefault();
        const form = document.getElementById('loginForm');
        if (form) form.submit();
    }
});

// ===== Dark Mode Toggle (optional) =====
function toggleDarkMode() {
    document.body.classList.toggle('dark-mode');
}

// ===== Console Easter Egg =====
console.log('%c🛡️ Security Gateway v1.0', 'color: #00bfff; font-size: 1.5em; font-weight: bold;');
console.log('%cAll inputs are scanned & secured at the gateway level.', 'color: #7f8fa3;');
console.log('%cSystem initialized and monitoring...', 'color: #00cc00;');
