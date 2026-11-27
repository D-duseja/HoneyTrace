
async function fetchData(endpoint) {
    const response = await fetch(endpoint);

    if (!response.ok) {
        throw new Error(`API error: ${response.status}`);
    }

    return response.json();
}


// ==========================================
// CHART CONFIGURATION
// ==========================================

let attackTrendChart = null;
let categoryChart = null;
let severityChart = null;

const chartColors = {
    accent: "#22d3a6",
    danger: "#fb6474",
    warning: "#fbbf24",
    blue: "#60a5fa",
    purple: "#a78bfa",
    muted: "#8998ae"
};

const chartTextColor = "#8998ae";


// Initialize chart defaults

if (typeof Chart !== "undefined") {
    Chart.defaults.color = chartTextColor;
    Chart.defaults.font.family = "Arial";
}


// ==========================================
// OVERVIEW STATISTICS
// ==========================================

async function loadOverview() {
    try {
        const data = await fetchData("/api/overview");

        document.getElementById("total-events").textContent =
            data.total_events;

        document.getElementById("total-sessions").textContent =
            data.total_sessions;

        document.getElementById("total-threats").textContent =
            data.total_threats;

        document.getElementById("unique-ips").textContent =
            data.unique_ips;

    } catch (error) {
        console.error("Overview error:", error);
    }
}


// ==========================================
// THREAT INTELLIGENCE
// ==========================================

async function loadThreats() {
    const container = document.getElementById("threat-list");

    try {
        const data = await fetchData("/api/threats");

        container.replaceChildren();

        if (!data.threats || data.threats.length === 0) {
            container.textContent = "No threats detected yet.";
            return;
        }

        data.threats.forEach(threat => {

            const item = document.createElement("div");
            item.className = "threat-item";

            const details = document.createElement("div");
            details.className = "threat-details";

            const category = document.createElement("strong");
            category.className = "threat-category";
            category.textContent = threat.category || "UNKNOWN";

            const ip = document.createElement("div");
            ip.className = "threat-meta";
            ip.textContent = `Source IP: ${threat.source_ip || "Unknown"}`;

            const reason = document.createElement("div");
            reason.className = "threat-reason";
            reason.textContent = threat.reason || "No reason available";

            const score = document.createElement("div");
            score.className = "risk-score";
            score.textContent = `Risk Score: ${threat.score ?? 0}/100`;

            details.append(category, ip, reason, score);

            const severity = document.createElement("span");
            severity.className = "severity";

            const level = (threat.severity || "UNKNOWN").toUpperCase();
            severity.textContent = level;

            if (level === "MEDIUM") {
                severity.classList.add("medium");
            } else if (level === "LOW") {
                severity.classList.add("low");
            }

            item.append(details, severity);
            container.appendChild(item);
        });

    } catch (error) {
        container.textContent = "Unable to load threats.";
        console.error("Threat error:", error);
    }
}


// ==========================================
// RECENT EVENTS
// ==========================================

async function loadEvents() {
    const table = document.getElementById("event-table");

    try {
        const data = await fetchData("/api/events?limit=20");

        table.replaceChildren();

        if (!data.events || data.events.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.textContent = "No events recorded yet.";

            row.appendChild(cell);
            table.appendChild(row);
            return;
        }

        data.events.forEach(event => {
            const row = document.createElement("tr");

            const values = [
                event.id,
                event.event_type,
                event.source_ip || "Unknown",
                event.service || "System",
                event.timestamp
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "--";
                row.appendChild(cell);
            });

            table.appendChild(row);
        });

    } catch (error) {
        console.error("Events error:", error);
    }
}


// ==========================================
// ATTACK ANALYTICS
// ==========================================


// 1. ATTACK TRENDS

async function loadAttackTrends() {

    if (typeof Chart === "undefined") {
        console.error("Chart.js is not loaded.");
        return;
    }

    try {

        const period = document.getElementById("trend-period").value;

        const data = await fetchData(
            `/api/analytics/trends?period=${period}`
        );

        const labels = data.trends.map(item => item.date);
        const counts = data.trends.map(item => item.count);

        document.getElementById("trend-total").textContent =
            data.total_attacks;

        if (!attackTrendChart) {

            const ctx = document.getElementById(
                "attack-trend-chart"
            );

            attackTrendChart = new Chart(ctx, {

                type: "line",

                data: {
                    labels: labels,

                    datasets: [{
                        label: "Detected Attacks",
                        data: counts,

                        borderColor: chartColors.accent,
                        backgroundColor: "rgba(34, 211, 166, 0.10)",

                        borderWidth: 2,
                        fill: true,

                        tension: 0.35,

                        pointRadius: 4,
                        pointHoverRadius: 7,

                        pointBackgroundColor: chartColors.accent
                    }]
                },

                options: {

                    responsive: true,
                    maintainAspectRatio: false,

                    plugins: {
                        legend: {
                            display: false
                        }
                    },

                    scales: {

                        x: {
                            grid: {
                                display: false
                            },

                            ticks: {
                                maxTicksLimit: 10
                            }
                        },

                        y: {
                            beginAtZero: true,

                            ticks: {
                                precision: 0
                            },

                            grid: {
                                color: "rgba(137, 152, 174, 0.12)"
                            }
                        }
                    }
                }
            });

        } else {

            attackTrendChart.data.labels = labels;
            attackTrendChart.data.datasets[0].data = counts;

            attackTrendChart.update("none");
        }

    } catch (error) {
        console.error("Attack trends error:", error);
    }
}


// 2. ATTACK CATEGORY DISTRIBUTION

async function loadCategoryAnalytics() {

    if (typeof Chart === "undefined") return;

    try {

        const data = await fetchData(
            "/api/analytics/categories"
        );

        const labels = data.categories.map(
            item => item.category
        );

        const counts = data.categories.map(
            item => item.count
        );

        const colors = [
            chartColors.accent,
            chartColors.danger,
            chartColors.warning,
            chartColors.blue,
            chartColors.purple,
            "#f472b6"
        ];

        if (!categoryChart) {

            categoryChart = new Chart(
                document.getElementById("category-chart"),
                {

                    type: "doughnut",

                    data: {
                        labels: labels,

                        datasets: [{
                            data: counts,

                            backgroundColor: labels.map(
                                (_, index) => colors[index % colors.length]
                            ),

                            borderColor: "#111c30",
                            borderWidth: 4,

                            hoverOffset: 8
                        }]
                    },

                    options: {

                        responsive: true,
                        maintainAspectRatio: false,

                        cutout: "68%",

                        plugins: {

                            legend: {
                                position: "bottom",

                                labels: {
                                    color: chartTextColor,
                                    padding: 18,
                                    usePointStyle: true
                                }
                            }
                        }
                    }
                }
            );

        } else {

            categoryChart.data.labels = labels;

            categoryChart.data.datasets[0].data = counts;

            categoryChart.data.datasets[0].backgroundColor =
                labels.map(
                    (_, index) => colors[index % colors.length]
                );

            categoryChart.update("none");
        }

    } catch (error) {
        console.error("Category analytics error:", error);
    }
}


// 3. SEVERITY DISTRIBUTION

async function loadSeverityAnalytics() {

    if (typeof Chart === "undefined") return;

    try {

        const data = await fetchData(
            "/api/analytics/severity"
        );

        const labels = data.distribution.map(
            item => item.severity
        );

        const counts = data.distribution.map(
            item => item.count
        );

        const severityColors = labels.map(level => {

            const colors = {
                LOW: chartColors.accent,
                MEDIUM: chartColors.warning,
                HIGH: chartColors.danger,
                CRITICAL: chartColors.purple
            };

            return colors[level] || chartColors.muted;
        });

        if (!severityChart) {

            severityChart = new Chart(
                document.getElementById("severity-chart"),
                {

                    type: "bar",

                    data: {

                        labels: labels,

                        datasets: [{
                            label: "Threat Count",

                            data: counts,

                            backgroundColor: severityColors,

                            borderRadius: 6,

                            barThickness: 35
                        }]
                    },

                    options: {

                        responsive: true,
                        maintainAspectRatio: false,

                        plugins: {
                            legend: {
                                display: false
                            }
                        },

                        scales: {

                            x: {
                                grid: {
                                    display: false
                                }
                            },

                            y: {
                                beginAtZero: true,

                                ticks: {
                                    precision: 0
                                },

                                grid: {
                                    color: "rgba(137, 152, 174, 0.12)"
                                }
                            }
                        }
                    }
                }
            );

        } else {

            severityChart.data.labels = labels;

            severityChart.data.datasets[0].data = counts;

            severityChart.data.datasets[0].backgroundColor =
                severityColors;

            severityChart.update("none");
        }

    } catch (error) {
        console.error("Severity analytics error:", error);
    }
}


// ==========================================
// LOAD ALL ANALYTICS
// ==========================================

async function loadAnalytics() {

    await Promise.all([
        loadAttackTrends(),
        loadCategoryAnalytics(),
        loadSeverityAnalytics()
    ]);

}


// ==========================================
// DASHBOARD REFRESH
// ==========================================

async function refreshDashboard() {

    await Promise.all([
        loadOverview(),
        loadThreats(),
        loadEvents(),
        loadAnalytics()
    ]);

}


// ==========================================
// INITIALIZATION
// ==========================================

document.getElementById("trend-period").addEventListener(
    "change",
    loadAttackTrends
);

refreshDashboard();
    
setInterval(refreshDashboard, 5000);
