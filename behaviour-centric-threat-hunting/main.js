document.addEventListener('DOMContentLoaded', () => {
    // Initialize Lucide Icons
    lucide.createIcons();

    // --- Charts Logic ---
    const initCharts = () => {
        // Behaviour Chart (Baseline vs Current)
        const behaviourCtx = document.getElementById('behaviourChart').getContext('2d');
        const gradientPrimary = behaviourCtx.createLinearGradient(0, 0, 0, 400);
        gradientPrimary.addColorStop(0, 'rgba(0, 71, 255, 0.2)');
        gradientPrimary.addColorStop(1, 'rgba(0, 71, 255, 0)');

        new Chart(behaviourCtx, {
            type: 'line',
            data: {
                labels: ['00:00', '04:00', '08:00', '12:00', '16:00', '20:00', '24:00'],
                datasets: [
                    {
                        label: 'Normal Baseline',
                        data: [30, 25, 60, 80, 75, 55, 40],
                        borderColor: '#A3AED0',
                        borderWidth: 2,
                        borderDash: [5, 5],
                        fill: false,
                        tension: 0.4
                    },
                    {
                        label: 'Current Activity',
                        data: [32, 28, 65, 85, 120, 95, 45],
                        borderColor: '#0047FF',
                        borderWidth: 3,
                        backgroundColor: gradientPrimary,
                        fill: true,
                        tension: 0.4,
                        pointBackgroundColor: '#0047FF',
                        pointBorderColor: '#fff',
                        pointBorderWidth: 2,
                        pointRadius: 4
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'top',
                        labels: {
                            usePointStyle: true,
                            font: { family: 'Outfit', size: 12 }
                        }
                    },
                    tooltip: {
                        backgroundColor: '#1B2559',
                        titleFont: { family: 'Outfit', size: 14 },
                        bodyFont: { family: 'Outfit', size: 12 },
                        padding: 12,
                        displayColors: false
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        grid: { color: 'rgba(0, 0, 0, 0.05)' },
                        ticks: { color: '#A3AED0', font: { family: 'Outfit' } }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: '#A3AED0', font: { family: 'Outfit' } }
                    }
                }
            }
        });

        // Risk Distribution Chart (Pie)
        const riskCtx = document.getElementById('riskDistributionChart').getContext('2d');
        new Chart(riskCtx, {
            type: 'doughnut',
            data: {
                labels: ['Low Risk', 'Medium Risk', 'Critical'],
                datasets: [{
                    data: [65, 25, 10],
                    backgroundColor: ['#01B574', '#FFB547', '#EE5D50'],
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            usePointStyle: true,
                            padding: 20,
                            font: { family: 'Outfit', size: 12 }
                        }
                    }
                }
            }
        });
    };

    // --- Mock Data ---
    const alerts = [
        {
            id: 1,
            title: "Abnormal Data Exfiltration",
            subtitle: "User 'jdoe-it' transferred 2.4GB to external IP 142.250.x.x",
            severity: "high",
            time: "12 mins ago"
        },
        {
            id: 2,
            title: "Unusual Login Pattern",
            subtitle: "Successful login from Singapore at 03:15 AM (Baseline: US/EST)",
            severity: "medium",
            time: "45 mins ago"
        },
        {
            id: 3,
            title: "Lateral Movement Detected",
            subtitle: "Endpoint SEC-WKS-04 attempting multiple SMB connections",
            severity: "high",
            time: "1 hour ago"
        },
        {
            id: 4,
            title: "New Service Execution",
            subtitle: "Unsigned binary 'svchost_upd.exe' started on Win-DB-01",
            severity: "low",
            time: "3 hours ago"
        }
    ];

    const monitoringItems = [
        { name: "CPU Load (Baseline: 42%)", status: "online", value: "48%" },
        { name: "Network I/O", status: "online", value: "1.2 Gbps" },
        { name: "Auth Failures", status: "warning", value: "12/min" },
        { name: "Process Spawning", status: "online", value: "Normal" },
        { name: "Memory Usage", status: "online", value: "6.4 GB" }
    ];

    // --- DOM Injection ---
    const renderAlerts = () => {
        const list = document.getElementById('alert-list');
        list.innerHTML = alerts.map(alert => `
            <div class="alert-item">
                <div class="alert-severity severity-${alert.severity}"></div>
                <div class="alert-content">
                    <div class="alert-title">${alert.title}</div>
                    <div class="alert-subtitle">${alert.subtitle}</div>
                </div>
                <div class="alert-time">${alert.time}</div>
                <div class="alert-actions">
                    <button class="btn-small btn-primary">Investigate</button>
                    <button class="btn-icon"><i data-lucide="more-horizontal"></i></button>
                </div>
            </div>
        `).join('');
        lucide.createIcons();
    };

    const renderMonitoring = () => {
        const list = document.getElementById('monitoring-list');
        list.innerHTML = monitoringItems.map(item => `
            <div class="monitoring-item">
                <div class="indicator" style="background-color: ${item.status === 'online' ? '#01B574' : '#FFB547'}"></div>
                <div class="monitoring-info">
                    <h4>${item.name}</h4>
                    <p>Current: ${item.value}</p>
                </div>
            </div>
        `).join('');
    };

    // --- Initial Call ---
    initCharts();
    renderAlerts();
    renderMonitoring();

    // Interactivity
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', (e) => {
            document.querySelector('.nav-item.active').classList.remove('active');
            item.classList.add('active');
        });
    });
});
