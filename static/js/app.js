// ============ Custom Cursor ============
const cursorDot = document.querySelector('.cursor-dot');
const cursorRing = document.querySelector('.cursor-ring');

let mouseX = 0, mouseY = 0;
let ringX = 0, ringY = 0;

document.addEventListener('mousemove', (e) => {
    mouseX = e.clientX;
    mouseY = e.clientY;
    cursorDot.style.left = mouseX + 'px';
    cursorDot.style.top = mouseY + 'px';
});

function animateRing() {
    ringX += (mouseX - ringX) * 0.15;
    ringY += (mouseY - ringY) * 0.15;
    cursorRing.style.left = ringX + 'px';
    cursorRing.style.top = ringY + 'px';
    requestAnimationFrame(animateRing);
}
animateRing();

// ============ Auth / Route Guard ============
function checkAuth() {
    const token = localStorage.getItem('vuln_token');
    const publicPaths = ['/login', '/'];
    const currentPath = window.location.pathname;
    
    if (!token && !publicPaths.includes(currentPath)) {
        window.location.href = '/login';
        return false;
    }
    return true;
}

// Run auth check on protected pages
if (!['/login', '/'].includes(window.location.pathname)) {
    checkAuth();
}

// ============ Sidebar Toggle ============
function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
}

// Close sidebar when clicking outside on mobile
document.addEventListener('click', (e) => {
    const sidebar = document.getElementById('sidebar');
    const toggle = document.querySelector('.menu-toggle');
    if (sidebar && sidebar.classList.contains('open')) {
        if (!sidebar.contains(e.target) && !toggle.contains(e.target)) {
            sidebar.classList.remove('open');
        }
    }
});

// ============ Toast Notifications ============
function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    
    const icons = {
        success: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00ff41" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>',
        error: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ff0040" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>',
        info: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00d4ff" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>'
    };
    
    toast.innerHTML = `${icons[type] || icons.info}<span>${message}</span>`;
    container.appendChild(toast);
    
    setTimeout(() => {
        toast.remove();
    }, 4000);
}

// ============ Logout Modal ============
function openLogoutModal() {
    const modal = document.getElementById('logout-modal');
    if (modal) {
        modal.classList.remove('hidden');
    }
}

function closeLogoutModal() {
    const modal = document.getElementById('logout-modal');
    if (modal) {
        modal.classList.add('hidden');
    }
}

function confirmLogout() {
    localStorage.removeItem('vuln_token');
    localStorage.removeItem('vuln_user');
    showToast('Logged out successfully', 'success');
    setTimeout(() => {
        window.location.href = '/login';
    }, 600);
}

// Close modal on overlay click
document.addEventListener('click', (e) => {
    const modal = document.getElementById('logout-modal');
    if (modal && e.target === modal) {
        closeLogoutModal();
    }
});

// Close modal on Escape key
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closeLogoutModal();
        // Close dropdowns
        document.querySelectorAll('.dropdown-menu').forEach(d => d.classList.remove('show'));
    }
});

// ============ Smooth Animations ============
function animateOnScroll() {
    const cards = document.querySelectorAll('.stat-card, .module-card, .result-card');
    cards.forEach(card => {
        const rect = card.getBoundingClientRect();
        if (rect.top < window.innerHeight * 0.9) {
            card.style.opacity = '1';
            card.style.transform = 'translateY(0)';
        }
    });
}

// Initialize card animations
document.addEventListener('DOMContentLoaded', () => {
    const cards = document.querySelectorAll('.stat-card, .module-card, .result-card');
    cards.forEach((card, i) => {
        card.style.opacity = '0';
        card.style.transform = 'translateY(20px)';
        card.style.transition = 'opacity 0.4s ease, transform 0.4s ease';
        setTimeout(() => {
            card.style.opacity = '1';
            card.style.transform = 'translateY(0)';
        }, i * 80);
    });
});

// ============ Keyboard Shortcuts ============
document.addEventListener('keydown', (e) => {
    // Ctrl+Enter to scan on scan page
    if (e.ctrlKey && e.key === 'Enter') {
        const scanBtn = document.getElementById('scan-btn');
        if (scanBtn && !scanBtn.disabled) {
            startScan();
        }
    }
});

// ============ Prevent cursor on touch devices ============
if ('ontouchstart' in window) {
    const dot = document.querySelector('.cursor-dot');
    const ring = document.querySelector('.cursor-ring');
    if (dot) dot.style.display = 'none';
    if (ring) ring.style.display = 'none';
    document.body.style.cursor = 'auto';
}

// ============ Focus Effects ============
document.querySelectorAll('input, button, a').forEach(el => {
    el.addEventListener('focus', () => {
        document.querySelector('.cursor-ring')?.classList.add('focus');
    });
    el.addEventListener('blur', () => {
        document.querySelector('.cursor-ring')?.classList.remove('focus');
    });
});
