// File: app_folder/static/js/scan_dashboard_host_list.js

// Fungsi sanitizeHTML (pastikan ini tersedia, bisa juga di file JS global)
function sanitizeHTML(str) {
    if (str === null || typeof str === 'undefined') return '';
    const temp = document.createElement('div');
    temp.textContent = str;
    return temp.innerHTML;
}

document.addEventListener('DOMContentLoaded', function () {
    console.log("Scan Dashboard Host List JS Loaded");

    const hostListContainer = document.getElementById('observium-style-device-list');
    const errorMessageDiv = document.getElementById('scanDashboardHostListErrorMessage');
    
    const apiDataElement = document.getElementById('scan-dashboard-host-list-api-data');
    const GET_ALL_HOSTS_API_URL = apiDataElement ? apiDataElement.dataset.getAllHostsUrl : null;
    const HOST_DETAIL_SCAN_URL_TEMPLATE = apiDataElement ? apiDataElement.dataset.hostDetailScanUrlTemplate : null;


    function displayMessage(targetDiv, message, type = "info") {
        if (!targetDiv) {
            console.error("Target div for message not found:", targetDiv);
            return;
        }
        let textColor = "text-slate-500 italic";
        let messageContent = sanitizeHTML(message);

        if (type === "error") {
            textColor = "text-red-600 font-semibold";
        } else if (type === "loading") {
            messageContent = `<span class="animate-pulse">${sanitizeHTML(message)}</span>`;
        }
        
        if (targetDiv === hostListContainer) {
            targetDiv.innerHTML = `<div class="text-center py-10 ${textColor}">${messageContent}</div>`;
        } else { 
             let bgColor = "bg-blue-50 border-blue-300"; 
             if (type === "error") bgColor = "bg-red-50 border-red-300";
             targetDiv.innerHTML = `<div class="p-3 my-2 rounded-md ${bgColor} ${textColor} border text-sm shadow-sm">${messageContent}</div>`;
        }
    }

    if (!hostListContainer) {
        console.error("Elemen UI utama 'observium-style-device-list' tidak ditemukan.");
        if (errorMessageDiv) displayMessage(errorMessageDiv, "Error: Komponen halaman utama tidak lengkap.", "error");
        return; 
    }
    if (!GET_ALL_HOSTS_API_URL) {
        console.error("URL API untuk mengambil daftar host tidak ditemukan.");
        displayMessage(hostListContainer, "Gagal memuat data: Konfigurasi URL API hilang.", "error");
        if (errorMessageDiv) displayMessage(errorMessageDiv, "Error: Konfigurasi URL API (get all hosts) tidak ditemukan.", "error");
        return;
    }

    function fetchAndRenderHostList() {
        console.log("Fetching all hosts from: " + GET_ALL_HOSTS_API_URL);
        displayMessage(hostListContainer, "Memuat data perangkat...", "loading");

        fetch(GET_ALL_HOSTS_API_URL)
            .then(response => {
                console.log("All hosts API response status:", response.status);
                if (!response.ok) {
                    return response.text().then(text => { 
                        throw new Error(`Gagal mengambil daftar host: ${response.status} ${text.substring(0,100)}`);
                    });
                }
                return response.json();
            })
            .then(hosts => {
                console.log("All hosts data received:", hosts);
                hostListContainer.innerHTML = ''; 
                if (errorMessageDiv) errorMessageDiv.innerHTML = '';

                if (hosts && Array.isArray(hosts) && hosts.length > 0) {
                    hosts.forEach(host => {
                        const hostElement = document.createElement('div');
                        hostElement.className = 'flex items-center justify-between p-2.5 bg-white hover:bg-slate-50 rounded-md border border-slate-200 transition-colors duration-150 shadow-sm group';
                        
                        let statusColorClass = 'bg-slate-400'; 
                        if (host.status === 'up') statusColorClass = 'bg-green-500';
                        else if (host.status === 'down') statusColorClass = 'bg-red-500';
                        else if (host.status === 'error') statusColorClass = 'bg-amber-500';

                        // Bagian Kiri: Status, Hostname, IP
                        const leftDiv = document.createElement('div');
                        leftDiv.className = 'flex items-center space-x-2.5 overflow-hidden flex-grow min-w-0'; // min-w-0 penting untuk truncate

                        const statusDot = document.createElement('span');
                        statusDot.className = `h-2.5 w-2.5 ${statusColorClass} rounded-full flex-shrink-0 ring-1 ring-offset-1 ring-white/50`;
                        statusDot.title = `Status: ${sanitizeHTML(host.status || 'Unknown')}`;
                        
                        const infoDiv = document.createElement('div');
                        infoDiv.className = 'text-sm overflow-hidden'; // overflow-hidden untuk truncate

                        const hostnameStrong = document.createElement('strong');
                        hostnameStrong.className = 'text-slate-700 font-semibold truncate block';
                        hostnameStrong.textContent = sanitizeHTML(host.hostname); 
                        hostnameStrong.title = sanitizeHTML(host.hostname);
                        
                        const ipSpan = document.createElement('span');
                        ipSpan.className = 'text-slate-500 text-xs truncate block';
                        ipSpan.textContent = `(${sanitizeHTML(host.ip_address)})`;
                        ipSpan.title = sanitizeHTML(host.ip_address);

                        infoDiv.appendChild(hostnameStrong);
                        infoDiv.appendChild(ipSpan);
                        leftDiv.appendChild(statusDot);
                        leftDiv.appendChild(infoDiv);

                        // Bagian Kanan: Tombol Aksi (misalnya, link ke halaman scan port detail)
                        const rightDiv = document.createElement('div');
                        rightDiv.className = 'flex-shrink-0 ml-3';
                        if (HOST_DETAIL_SCAN_URL_TEMPLATE) {
                            const detailScanUrl = HOST_DETAIL_SCAN_URL_TEMPLATE.replace('0', host.host_id);
                            const actionLink = document.createElement('a');
                            actionLink.href = detailScanUrl;
                            actionLink.className = "text-indigo-600 hover:text-indigo-800 p-1 rounded-md hover:bg-indigo-100 transition-colors";
                            actionLink.title = `Pindai Port Detail (Nmap) untuk ${sanitizeHTML(host.ip_address)}`;
                            actionLink.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" class="h-4 w-4 inline-block" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0zM10 7v3m0 0v3m0-3h3m-3 0H7" /></svg>`;
                            rightDiv.appendChild(actionLink);
                        }
                        
                        hostElement.appendChild(leftDiv);
                        hostElement.appendChild(rightDiv);
                        hostListContainer.appendChild(hostElement);
                    });
                } else {
                    console.log("Tidak ada data host valid untuk ditampilkan.");
                    displayMessage(hostListContainer, "Tidak ada perangkat yang terdaftar atau data tidak tersedia.", "info");
                }
            })
            .catch(error => {
                console.error("Error fetching host list for scan dashboard:", error);
                displayMessage(hostListContainer, `Gagal memuat daftar perangkat: ${error.message}`, "error");
                if (errorMessageDiv) displayMessage(errorMessageDiv, `Error mengambil data perangkat dari server: ${error.message}`, "error");
            });
    }
    
    // Panggil fungsi untuk memuat data host saat halaman dimuat
    fetchAndRenderHostList();

    // Tidak ada polling otomatis untuk kesederhanaan awal.
    // Jika ingin polling, tambahkan setInterval di sini untuk memanggil fetchAndRenderHostList().
});
