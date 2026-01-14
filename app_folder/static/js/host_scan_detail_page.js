// File: app_folder/static/js/host_scan_detail_page.js

function sanitizeHTML(str) {
    if (str === null || typeof str === 'undefined') return '';
    const temp = document.createElement('div');
    temp.textContent = str;
    return temp.innerHTML;
}

document.addEventListener('DOMContentLoaded', function () {
    console.log("Host Scan Detail Page JS Loaded - v5 (Chart.js Latency Focus)");

    const pageGlobalStatusDiv = document.getElementById('scanDetailPageGlobalStatus');
    
    const refreshLatencyBtnDetail = document.getElementById('refreshHostLatencyBtnDetail');
    const latencyResultDiv = document.getElementById('pingLatencyResultDisplay'); 
    const infoHostStatusSpan = document.getElementById('infoHostPingStatus'); 

    const latencySparklineCanvas = document.getElementById('latencySparklineChartCanvas');
    const latencySparklineMessage = document.getElementById('latencySparklineMessage');
    let latencySparklineInstance = null;


    const apiDataElement = document.getElementById('host-scan-detail-api-data');
    const GET_LATENCY_URL_TEMPLATE = apiDataElement ? apiDataElement.dataset.getLatencyUrlTemplate : null;
    const LATENCY_HISTORY_API_URL = apiDataElement ? apiDataElement.dataset.latencyHistoryUrlTemplate : null;
    // ... (URL dan CSRF token lain jika masih ada fitur Nmap scan) ...
    const TRIGGER_NMAP_SCAN_URL_TEMPLATE = apiDataElement ? apiDataElement.dataset.triggerNmapScanUrlTemplate : null;
    const CSRF_TOKEN = apiDataElement ? apiDataElement.dataset.csrfToken : null;
    

    const fullLatencyHistoryCanvas = document.getElementById('fullLatencyHistoryChartCanvas');
    const fullLatencyHistoryMessage = document.getElementById('fullLatencyHistoryChartMessage');
    let fullLatencyHistoryChartInstance = null;

    function displayPageGlobalStatus(message, type = "info", duration = 7000) {
        if (!pageGlobalStatusDiv) return;
        let colorClasses = "bg-blue-100 text-blue-700 border-blue-400";
        if(type === "error") colorClasses = "bg-red-100 text-red-700 border-red-400";
        if(type === "success") colorClasses = "bg-green-100 text-green-700 border-green-400";
        if(type === "warning") colorClasses = "bg-yellow-100 text-yellow-700 border-yellow-400";
        
        const msgId = 'global-page-msg-' + Date.now();
        const msgElement = document.createElement('div');
        msgElement.id = msgId;
        msgElement.className = `p-3 mb-3 rounded-md border text-sm shadow-sm opacity-0 transition-opacity duration-300 ease-in-out ${colorClasses}`;
        msgElement.innerHTML = sanitizeHTML(message);
        
        pageGlobalStatusDiv.innerHTML = ''; 
        pageGlobalStatusDiv.appendChild(msgElement);
        requestAnimationFrame(() => { msgElement.classList.remove('opacity-0');});

        if(duration > 0) {
            setTimeout(() => {
                msgElement.classList.add('opacity-0');
                setTimeout(() => { msgElement.remove(); }, 300);
            }, duration);
        }
    }

    // --- LOGIKA UNTUK REFRESH LATENCY SAAT INI ---
    if (refreshLatencyBtnDetail && latencyResultDiv && GET_LATENCY_URL_TEMPLATE && infoHostStatusSpan) {
        refreshLatencyBtnDetail.addEventListener('click', function() {
            const apiUrl = GET_LATENCY_URL_TEMPLATE; 
            console.log("Refreshing current latency from: " + apiUrl);
            // ... (logika fetch dan update DOM untuk latency saat ini seperti sebelumnya) ...
            // Setelah me-refresh latency saat ini, panggil juga render untuk kedua chart
            fetch(apiUrl)
                .then(response => response.json())
                .then(data => {
                    // ... (update DOM untuk latency saat ini) ...
                    displayPageGlobalStatus("Status & Latency berhasil diperbarui.", "success", 3000);
                    if (typeof Chart !== 'undefined' && typeof dateFns !== 'undefined') {
                        renderLatencySparkline(); 
                        renderFullLatencyHistoryChart();
                    }
                })
                .catch(error => { 
                    console.error("Error refreshing current latency:", error);
                    displayPageGlobalStatus(`Error refresh latency: ${error.message}`, "error");
                 })
                .finally(() => { /* ... enable tombol ... */ });
        });
    }

    // --- Fungsi untuk mengambil dan merender Sparkline Latency (Chart.js) ---
    function renderLatencySparkline() {
        if (!latencySparklineCanvas) {
            console.warn("Sparkline: Elemen canvas 'latencySparklineChartCanvas' tidak ditemukan.");
            return;
        }
        if (!LATENCY_HISTORY_API_URL) {
            if (latencySparklineMessage) latencySparklineMessage.textContent = 'Konfigurasi API riwayat latency hilang.';
            console.error("Sparkline: URL API riwayat latency tidak tersedia.");
            return;
        }
        if (typeof Chart === 'undefined' || typeof dateFns === 'undefined') {
            if (latencySparklineMessage) latencySparklineMessage.textContent = 'Chart tidak dapat dimuat (pustaka chart hilang).';
            console.error("Sparkline: Pustaka Chart.js atau adapter tanggal (date-fns) tidak termuat.");
            return;
        }
        
        const apiUrl = LATENCY_HISTORY_API_URL; 
        console.log("Sparkline: Fetching latency history from: " + apiUrl);
        if(latencySparklineMessage) latencySparklineMessage.textContent = 'Memuat...';
        latencySparklineCanvas.style.display = 'none'; 

        fetch(apiUrl)
            .then(response => {
                if (!response.ok) {
                    return response.json().then(err => { throw new Error(err.error || err.message || `Network error: ${response.status}`); });
                }
                return response.json();
            })
            .then(apiData => {
                console.log("Sparkline: Data riwayat latency diterima:", apiData);
                if (latencySparklineMessage) latencySparklineMessage.textContent = ''; 
                
                if (apiData && apiData.series && apiData.series[0] && apiData.series[0].data && apiData.series[0].data.length > 0) {
                    latencySparklineCanvas.style.display = 'block';
                    const rawData = apiData.series[0].data;
                    // Data untuk Chart.js: array objek {x: Date, y: value}
                    const chartDataPoints = rawData.map(dp => ({ 
                        x: new Date(dp[0]), // Konversi string ISO ke objek Date
                        y: (dp[1] !== null && !isNaN(parseFloat(dp[1]))) ? parseFloat(dp[1]) : null 
                    }));

                    if (latencySparklineInstance) { latencySparklineInstance.destroy(); }

                    const ctx = latencySparklineCanvas.getContext('2d');
                    latencySparklineInstance = new Chart(ctx, {
                        type: 'line',
                        data: {
                            // labels tidak diperlukan jika data berupa objek {x,y} dan sumbu x adalah 'time'
                            datasets: [{
                                label: apiData.series[0].name || 'Avg Latency',
                                data: chartDataPoints, // Menggunakan data yang sudah diproses
                                borderColor: '#3b82f6', 
                                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                                borderWidth: 1, 
                                pointRadius: 0, 
                                pointHoverRadius: 2,
                                fill: true, 
                                tension: 0.4, 
                                spanGaps: true 
                            }]
                        },
                        options: { 
                            responsive: true, maintainAspectRatio: false,
                            scales: { 
                                x: { type: 'time', adapters: { date: { id: 'date-fns' } }, time: { unit: 'hour', tooltipFormat: 'dd MMM HH:mm' }, display: false }, 
                                y: { display: false, beginAtZero: true, suggestedMin: 0 } 
                            },
                            plugins: { 
                                legend: { display: false }, 
                                tooltip: { 
                                    mode: 'index', intersect: false, 
                                    callbacks: { 
                                        title: (items) => items.length ? new Date(items[0].parsed.x).toLocaleTimeString('id-ID', {hour:'2-digit', minute:'2-digit'}) : '',
                                        label: (ctxEl) => ctxEl.parsed.y !== null ? `${ctxEl.dataset.label || 'Latency'}: ${ctxEl.parsed.y.toFixed(1)} ms` : 'N/A'
                                    }
                                }
                            }
                        }
                    });
                } else {
                    if (latencySparklineMessage) latencySparklineMessage.textContent = 'Tidak ada riwayat latency.';
                    latencySparklineCanvas.style.display = 'none';
                    console.log("Sparkline: Tidak ada data riwayat latency yang cukup.");
                }
            })
            .catch(error => {
                console.error('Sparkline: Error fetching latency history:', error);
                if (latencySparklineMessage) latencySparklineMessage.textContent = `Gagal: ${sanitizeHTML(error.message)}`;
                latencySparklineCanvas.style.display = 'none';
            });
    }

    // --- Fungsi untuk mengambil dan merender Chart Riwayat Latency Besar (Chart.js) ---
    function renderFullLatencyHistoryChart() {
        if (!fullLatencyHistoryCanvas || !LATENCY_HISTORY_API_URL) {
            if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Chart besar tidak dapat dimuat (konfigurasi hilang).';
            console.warn("Full Chart: Elemen canvas atau URL API riwayat latency tidak tersedia.");
            return;
        }
         if (typeof Chart === 'undefined' || typeof dateFns === 'undefined') {
            if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Chart besar tidak dapat dimuat (pustaka chart hilang).';
            console.error("Full Chart: Pustaka Chart.js atau adapter tanggal (date-fns) tidak termuat.");
            return;
        }
        
        const apiUrl = LATENCY_HISTORY_API_URL; 
        console.log("Full Chart: Fetching latency history from: " + apiUrl);
        if(fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Memuat data riwayat latency...';
        fullLatencyHistoryCanvas.style.display = 'none';

        fetch(apiUrl)
            .then(response => response.json())
            .then(apiData => {
                console.log("Full Chart: Data riwayat latency diterima:", apiData);
                if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = ''; 
                
                if (apiData && apiData.series && apiData.series[0] && apiData.series[0].data && apiData.series[0].data.length > 0) {
                    fullLatencyHistoryCanvas.style.display = 'block';
                    const rawData = apiData.series[0].data;
                    const chartDataPoints = rawData.map(dp => ({ 
                        x: dp[0], // Biarkan sebagai string ISO, Chart.js adapter akan mem-parse
                        y: (dp[1] !== null && !isNaN(parseFloat(dp[1]))) ? parseFloat(dp[1]) : null 
                    }));

                    if (fullLatencyHistoryChartInstance) { fullLatencyHistoryChartInstance.destroy(); }

                    const ctx = fullLatencyHistoryCanvas.getContext('2d');
                    fullLatencyHistoryChartInstance = new Chart(ctx, {
                        type: 'line',
                        data: {
                            datasets: [{
                                label: apiData.series[0].name || 'Avg Latency (ms)',
                                data: chartDataPoints,
                                borderColor: '#0ea5e9', 
                                backgroundColor: 'rgba(14, 165, 233, 0.1)',
                                borderWidth: 2, pointRadius: 2, pointHoverRadius: 5, pointBackgroundColor: '#0ea5e9',
                                fill: true, tension: 0.3, spanGaps: true
                            }]
                        },
                        options: { 
                            responsive: true, maintainAspectRatio: false,
                            scales: {
                                x: {
                                    type: 'time',
                                    adapters: { date: { locale: dateFns.locale.id } }, // Menggunakan locale date-fns jika perlu (misal, untuk format bahasa Indonesia)
                                    time: { 
                                        unit: 'hour', 
                                        tooltipFormat: 'PPpp', // Format date-fns: 'dd MMM yyyy, HH:mm:ss'
                                        displayFormats: { hour: 'HH:mm', day: 'dd MMM' } 
                                    },
                                    title: { display: true, text: 'Waktu' }, 
                                    grid: { display: false }
                                },
                                y: {
                                    beginAtZero: true, 
                                    title: { display: true, text: 'Avg. Latency (ms)' },
                                    ticks: { precision: 0, callback: function(value) { return value + ' ms';} }
                                }
                            },
                            plugins: {
                                legend: { position: 'top', labels:{ usePointStyle:true } },
                                tooltip: { 
                                    mode: 'index', intersect: false,
                                    callbacks: { 
                                        label: function(context) { 
                                            let label = context.dataset.label || '';
                                            if (label) { label += ': '; }
                                            if (context.parsed.y !== null && !isNaN(context.parsed.y)) {
                                                label += context.parsed.y.toFixed(1) + ' ms';
                                            } else { label += 'N/A'; }
                                            return label;
                                        } 
                                    } 
                                }
                            }
                        }
                    });
                } else {
                    if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Tidak ada data riwayat latency yang cukup untuk chart besar.';
                    fullLatencyHistoryCanvas.style.display = 'none';
                    console.log("Full Chart: Tidak ada data riwayat latency yang cukup.");
                }
            })
            .catch(error => {
                console.error('Error fetching latency history for Full Chart:', error);
                if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = `Gagal memuat chart: ${sanitizeHTML(error.message)}`;
                fullLatencyHistoryCanvas.style.display = 'none';
            });
    }

    function renderFullLatencyHistoryChart() {
        if (!fullLatencyHistoryCanvas || !LATENCY_HISTORY_API_URL) { // Cek LATENCY_HISTORY_API_URL
            if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Chart besar tidak dapat dimuat (konfigurasi hilang).';
            console.warn("Full Chart: Elemen canvas atau URL API riwayat latency tidak tersedia.");
            return;
        }
         if (typeof Chart === 'undefined' || typeof dateFns === 'undefined') {
            if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Chart besar tidak dapat dimuat (pustaka chart hilang).';
            console.error("Full Chart: Pustaka Chart.js atau adapter tanggal (date-fns) tidak termuat.");
            return;
        }
        
        const apiUrl = LATENCY_HISTORY_API_URL; // Menggunakan URL yang sudah diambil
        console.log("Full Chart: Fetching REAL latency history from: " + apiUrl);
        if(fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Memuat data riwayat latency...';
        fullLatencyHistoryCanvas.style.display = 'none';

        fetch(apiUrl)
            .then(response => response.json())
            .then(apiData => {
                console.log("Full Chart: Data riwayat latency diterima:", apiData);
                if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = ''; 
                
                if (apiData && apiData.series && apiData.series[0] && apiData.series[0].data && apiData.series[0].data.length > 0) {
                    fullLatencyHistoryCanvas.style.display = 'block';
                    const rawData = apiData.series[0].data;
                    const chartDataPoints = rawData.map(dp => ({ x: dp[0], y: dp[1] })); 

                    if (fullLatencyHistoryChartInstance) { fullLatencyHistoryChartInstance.destroy(); }

                    const ctx = fullLatencyHistoryCanvas.getContext('2d');
                    fullLatencyHistoryChartInstance = new Chart(ctx, {
                        type: 'line',
                        data: {
                            datasets: [{
                                label: apiData.series[0].name || 'Avg Latency (ms)',
                                data: chartDataPoints,
                                borderColor: '#0ea5e9', 
                                backgroundColor: 'rgba(14, 165, 233, 0.1)',
                                borderWidth: 2, pointRadius: 2, pointHoverRadius: 5, pointBackgroundColor: '#0ea5e9',
                                fill: true, tension: 0.3, spanGaps: true
                            }]
                        },
                        options: { 
                            responsive: true, maintainAspectRatio: false,
                            scales: {
                                x: {
                                    type: 'time',
                                    adapters: { date: { locale: dateFns.locale.id } }, 
                                    time: { 
                                        unit: 'hour', 
                                        tooltipFormat: 'PPpp', 
                                        displayFormats: { hour: 'HH:mm', day: 'dd MMM' } 
                                    },
                                    title: { display: true, text: 'Waktu' }, 
                                    grid: { display: false }
                                },
                                y: {
                                    beginAtZero: true, 
                                    title: { display: true, text: 'Avg. Latency (ms)' },
                                    ticks: { precision: 0, callback: function(value) { return value + ' ms';} }
                                }
                            },
                            plugins: {
                                legend: { position: 'top', labels:{ usePointStyle:true } },
                                tooltip: { 
                                    mode: 'index', intersect: false,
                                    callbacks: { 
                                        label: function(context) { 
                                            let label = context.dataset.label || '';
                                            if (label) { label += ': '; }
                                            if (context.parsed.y !== null && !isNaN(context.parsed.y)) {
                                                label += context.parsed.y.toFixed(1) + ' ms';
                                            } else { label += 'N/A'; }
                                            return label;
                                        } 
                                    } 
                                }
                            }
                        }
                    });
                } else {
                    if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Tidak ada data riwayat latency yang cukup untuk chart besar.';
                    fullLatencyHistoryCanvas.style.display = 'none';
                    console.log("Full Chart: Tidak ada data riwayat latency yang cukup.");
                }
            })
            .catch(error => {
                console.error('Error fetching latency history for Full Chart:', error);
                if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = `Gagal memuat chart: ${sanitizeHTML(error.message)}`;
                fullLatencyHistoryCanvas.style.display = 'none';
            });
    }

    // Panggil fungsi untuk merender kedua chart saat halaman dimuat
    if (typeof Chart !== 'undefined' && typeof dateFns !== 'undefined') { // Pastikan dateFns juga dicek
        renderLatencySparkline();
        renderFullLatencyHistoryChart()
    } else {
        console.error("Chart.js atau date-fns adapter tidak termuat. Chart tidak dapat dirender.");
        if (latencySparklineMessage) latencySparklineMessage.textContent = 'Error: Pustaka Chart/Adapter tidak termuat.';
        if (latencySparklineCanvas) latencySparklineCanvas.style.display = 'none';
        if (fullLatencyHistoryMessage) fullLatencyHistoryMessage.textContent = 'Error: Pustaka Chart/Adapter tidak termuat.';
        if (fullLatencyHistoryCanvas) fullLatencyHistoryCanvas.style.display = 'none';
    }
    
    // ... (Logika Nmap Port Scan tetap sama) ...
});
