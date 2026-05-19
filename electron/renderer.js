const { ipcRenderer } = require('electron');
const fs = require('fs');
const path = require('path');
const { dialog } = require('@electron/remote');

let isFuzzing = false;
let packetCount = 0;
let errorCount = 0;
let criticalCount = 0;
let corpusSize = 0;
let coveragePoints = 0;
let adaptationCount = 0;
let latestCrashPayload = null;
let latestCrashReason = '';

const MAX_LOG_ENTRIES = 500;
const LOG_BATCH_INTERVAL = 100;
let logBuffer = [];
let logFlushTimer = null;
let logContainerScrolling = false;
let coverageData = [];
let chartContext = null;

const dbTypeSelect = document.getElementById('dbType');
const targetIpInput = document.getElementById('targetIp');
const targetPortInput = document.getElementById('targetPort');
const durationInput = document.getElementById('duration');
const startBtn = document.getElementById('startBtn');
const stopBtn = document.getElementById('stopBtn');
const testConnectionBtn = document.getElementById('testConnectionBtn');
const exportCrashBtn = document.getElementById('exportCrashBtn');
const connectionStatus = document.getElementById('connectionStatus');
const crashInfo = document.getElementById('crashInfo');
const statusDot = document.getElementById('statusDot');
const statusText = document.getElementById('statusText');
const packetCountEl = document.getElementById('packetCount');
const errorCountEl = document.getElementById('errorCount');
const criticalCountEl = document.getElementById('criticalCount');
const corpusSizeEl = document.getElementById('corpusSize');
const coveragePointsEl = document.getElementById('coveragePoints');
const adaptationCountEl = document.getElementById('adaptationCount');
const logContainer = document.getElementById('logContainer');

dbTypeSelect.addEventListener('change', () => {
    const dbType = dbTypeSelect.value;
    if (dbType === 'mysql') {
        targetPortInput.value = '3306';
    } else if (dbType === 'postgres') {
        targetPortInput.value = '5432';
    }
});

testConnectionBtn.addEventListener('click', async () => {
    const host = targetIpInput.value;
    const port = parseInt(targetPortInput.value);
    
    testConnectionBtn.disabled = true;
    testConnectionBtn.textContent = '测试中...';
    
    try {
        const connected = await ipcRenderer.invoke('test-connection', host, port);
        connectionStatus.style.display = 'block';
        if (connected) {
            connectionStatus.className = 'connection-status connected';
            connectionStatus.textContent = '✓ 连接成功';
        } else {
            connectionStatus.className = 'connection-status disconnected';
            connectionStatus.textContent = '✗ 连接失败';
        }
    } catch (error) {
        connectionStatus.style.display = 'block';
        connectionStatus.className = 'connection-status disconnected';
        connectionStatus.textContent = '✗ 测试出错: ' + error.message;
    }
    
    testConnectionBtn.disabled = false;
    testConnectionBtn.textContent = '测试连接';
});

startBtn.addEventListener('click', async () => {
    const config = {
        dbType: dbTypeSelect.value,
        targetIp: targetIpInput.value,
        port: parseInt(targetPortInput.value),
        duration: parseInt(durationInput.value)
    };

    packetCount = 0;
    errorCount = 0;
    criticalCount = 0;
    corpusSize = 0;
    coveragePoints = 0;
    adaptationCount = 0;
    coverageData = [];
    packetCountEl.textContent = '0';
    errorCountEl.textContent = '0';
    criticalCountEl.textContent = '0';
    corpusSizeEl.textContent = '0';
    coveragePointsEl.textContent = '0';
    adaptationCountEl.textContent = '0';
    statusDot.className = 'status-dot';
    logBuffer = [];
    if (logFlushTimer) {
        clearTimeout(logFlushTimer);
        logFlushTimer = null;
    }

    initChart();
    isFuzzing = true;
    updateUIState();
    
    addLog({
        timestamp: new Date().toISOString(),
        level: 'INFO',
        message: `开始 fuzzing 测试: ${config.targetIp}:${config.port} (${config.dbType})`
    });

    try {
        await ipcRenderer.invoke('start-fuzzing', config);
    } catch (error) {
        addLog({
            timestamp: new Date().toISOString(),
            level: 'ERROR',
            message: `启动失败: ${error.message}`
        });
    }
    
    isFuzzing = false;
    updateUIState();
});

exportCrashBtn.addEventListener('click', async () => {
    if (!latestCrashPayload) {
        return;
    }

    const result = await ipcRenderer.invoke('export-crash-payload', latestCrashPayload, latestCrashReason);
    if (result.success) {
        addLog({
            timestamp: new Date().toISOString(),
            level: 'INFO',
            message: `Crash 数据包已导出: ${result.path}`
        });
    }
});

stopBtn.addEventListener('click', async () => {
    await ipcRenderer.invoke('stop-fuzzing');
    isFuzzing = false;
    updateUIState();
    
    if (logFlushTimer) {
        clearTimeout(logFlushTimer);
        flushLogBuffer();
    }
    
    addLog({
        timestamp: new Date().toISOString(),
        level: 'INFO',
        message: '用户手动停止测试'
    });
});

ipcRenderer.on('fuzzer-log', (event, log) => {
    if (log.level === 'STATS') {
        if (log.corpus_size !== undefined) {
            corpusSize = log.corpus_size;
            corpusSizeEl.textContent = corpusSize;
        }
        if (log.total_coverage !== undefined) {
            coveragePoints = log.total_coverage;
            coveragePointsEl.textContent = coveragePoints;
        }
        if (log.coverage_data) {
            coverageData = log.coverage_data;
            updateChart();
        }
        if (log.message && log.message.includes('Strategy')) {
            adaptationCount++;
            adaptationCountEl.textContent = adaptationCount;
        }
        return;
    }

    if (log.level === 'EXPORT_CRASH') {
        latestCrashPayload = log.payload;
        latestCrashReason = log.message;
        exportCrashBtn.disabled = false;
        crashInfo.textContent = `已捕获 Crash 数据包 (${Math.floor(log.payload.length / 2)} bytes)`;
        crashInfo.style.color = '#ff6b6b';
    }

    if (log.message && log.message.includes('payload')) {
        packetCount++;
        packetCountEl.textContent = packetCount;
    }
    
    if (log.level === 'ERROR') {
        errorCount++;
        errorCountEl.textContent = errorCount;
    } else if (log.level === 'CRITICAL') {
        criticalCount++;
        criticalCountEl.textContent = criticalCount;
        statusDot.className = 'status-dot error';
    }
    
    if (log.level === 'CRITICAL' || log.level === 'ERROR') {
        addLog(log);
    } else {
        addLogToBuffer(log);
    }
});

function addLogToBuffer(log) {
    logBuffer.push(log);
    
    if (!logFlushTimer) {
        logFlushTimer = setTimeout(flushLogBuffer, LOG_BATCH_INTERVAL);
    }
}

function flushLogBuffer() {
    if (logBuffer.length === 0) {
        logFlushTimer = null;
        return;
    }
    
    const fragment = document.createDocumentFragment();
    const batchSize = Math.min(logBuffer.length, 50);
    
    for (let i = 0; i < batchSize; i++) {
        const log = logBuffer[i];
        const entry = createLogElement(log);
        fragment.appendChild(entry);
    }
    
    logContainer.appendChild(fragment);
    
    while (logContainer.children.length > MAX_LOG_ENTRIES) {
        logContainer.removeChild(logContainer.firstChild);
    }
    
    if (!logContainerScrolling) {
        logContainer.scrollTop = logContainer.scrollHeight;
    }
    
    logBuffer = logBuffer.slice(batchSize);
    
    if (logBuffer.length > 0) {
        logFlushTimer = setTimeout(flushLogBuffer, LOG_BATCH_INTERVAL);
    } else {
        logFlushTimer = null;
    }
}

function updateUIState() {
    startBtn.disabled = isFuzzing;
    stopBtn.disabled = !isFuzzing;
    dbTypeSelect.disabled = isFuzzing;
    targetIpInput.disabled = isFuzzing;
    targetPortInput.disabled = isFuzzing;
    durationInput.disabled = isFuzzing;
    testConnectionBtn.disabled = isFuzzing;
    
    if (isFuzzing) {
        statusDot.className = 'status-dot active';
        statusText.textContent = '测试中...';
    } else {
        statusDot.className = 'status-dot';
        statusText.textContent = '就绪';
    }
}

function createLogElement(log) {
    const entry = document.createElement('div');
    entry.className = `log-entry log-${log.level || 'INFO'}`;
    
    const timestamp = new Date(log.timestamp).toLocaleTimeString();
    let html = `
        <div class="log-timestamp">[${log.level}] ${timestamp}</div>
        <div class="log-message">${escapeHtml(log.message)}</div>
    `;
    
    if (log.payload) {
        html += `<div class="log-payload">Payload: ${escapeHtml(log.payload)}</div>`;
    }
    
    if (log.stack_trace) {
        html += `<div class="log-stack">${escapeHtml(log.stack_trace)}</div>`;
    }
    
    entry.innerHTML = html;
    return entry;
}

function addLog(log) {
    const entry = createLogElement(log);
    logContainer.appendChild(entry);
    
    while (logContainer.children.length > MAX_LOG_ENTRIES) {
        logContainer.removeChild(logContainer.firstChild);
    }
    
    if (!logContainerScrolling) {
        logContainer.scrollTop = logContainer.scrollHeight;
    }
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function initChart() {
    const canvas = document.getElementById('coverageChart');
    const ctx = canvas.getContext('2d');
    
    const container = canvas.parentElement;
    canvas.width = container.clientWidth;
    canvas.height = container.clientHeight;
    
    chartContext = ctx;
    drawChart();
}

function drawChart() {
    if (!chartContext) return;
    
    const canvas = chartContext.canvas;
    const ctx = chartContext;
    const width = canvas.width;
    const height = canvas.height;
    const padding = { top: 20, right: 20, bottom: 30, left: 50 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;

    ctx.clearRect(0, 0, width, height);

    ctx.fillStyle = 'rgba(0, 0, 0, 0.1)';
    ctx.fillRect(padding.left, padding.top, chartWidth, chartHeight);

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.1)';
    ctx.lineWidth = 1;
    
    for (let i = 0; i <= 5; i++) {
        const y = padding.top + (chartHeight / 5) * i;
        ctx.beginPath();
        ctx.moveTo(padding.left, y);
        ctx.lineTo(width - padding.right, y);
        ctx.stroke();
    }

    if (coverageData.length < 2) {
        ctx.fillStyle = '#888';
        ctx.font = '12px sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('等待覆盖数据...', width / 2, height / 2);
        return;
    }

    const maxX = Math.max(...coverageData.map(d => d[0]), 1);
    const maxY = Math.max(...coverageData.map(d => d[1]), 1);

    ctx.strokeStyle = '#00d4ff';
    ctx.lineWidth = 2;
    ctx.beginPath();
    
    coverageData.forEach((point, i) => {
        const x = padding.left + (point[0] / maxX) * chartWidth;
        const y = padding.top + chartHeight - (point[1] / maxY) * chartHeight;
        
        if (i === 0) {
            ctx.moveTo(x, y);
        } else {
            ctx.lineTo(x, y);
        }
    });
    
    ctx.stroke();

    ctx.fillStyle = 'rgba(0, 212, 255, 0.2)';
    ctx.beginPath();
    coverageData.forEach((point, i) => {
        const x = padding.left + (point[0] / maxX) * chartWidth;
        const y = padding.top + chartHeight - (point[1] / maxY) * chartHeight;
        
        if (i === 0) {
            ctx.moveTo(x, y);
        } else {
            ctx.lineTo(x, y);
        }
    });
    ctx.lineTo(padding.left + chartWidth, padding.top + chartHeight);
    ctx.lineTo(padding.left, padding.top + chartHeight);
    ctx.closePath();
    ctx.fill();

    ctx.fillStyle = '#888';
    ctx.font = '11px sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('时间 (秒)', width / 2, height - 5);

    ctx.save();
    ctx.translate(12, height / 2);
    ctx.rotate(-Math.PI / 2);
    ctx.fillText('覆盖点数', 0, 0);
    ctx.restore();

    ctx.fillStyle = '#00d4ff';
    ctx.font = 'bold 12px sans-serif';
    ctx.textAlign = 'right';
    ctx.fillText(`${coveragePoints}`, width - padding.right - 5, padding.top + 15);
}

function updateChart() {
    drawChart();
}

window.addEventListener('resize', () => {
    if (chartContext) {
        const canvas = chartContext.canvas;
        const container = canvas.parentElement;
        canvas.width = container.clientWidth;
        canvas.height = container.clientHeight;
        drawChart();
    }
});
