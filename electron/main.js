const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const net = require('net');
const fs = require('fs');

require('@electron/remote/main').initialize();

let mainWindow;
let fuzzerProcess = null;

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1400,
        height: 900,
        webPreferences: {
            nodeIntegration: true,
            contextIsolation: false,
            enableRemoteModule: true
        }
    });

    require('@electron/remote/main').enable(mainWindow.webContents);

    mainWindow.loadFile('electron/index.html');
    mainWindow.webContents.openDevTools();

    mainWindow.on('closed', () => {
        if (fuzzerProcess) {
            fuzzerProcess.kill();
        }
        mainWindow = null;
    });
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
        app.quit();
    }
});

app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
        createWindow();
    }
});

ipcMain.handle('start-fuzzing', async (event, config) => {
    if (fuzzerProcess) {
        fuzzerProcess.kill();
    }

    const fuzzerPath = path.join(__dirname, '..', 'rust-fuzzer', 'target', 'release', 'db_fuzzer');
    
    return new Promise((resolve, reject) => {
        try {
            fuzzerProcess = spawn(fuzzerPath, [JSON.stringify(config)]);

            let stdoutBuffer = '';
            const MAX_BUFFER_SIZE = 1024 * 1024;

            fuzzerProcess.stdout.on('data', (data) => {
                try {
                    const chunk = data.toString('utf8');
                    stdoutBuffer += chunk;

                    if (stdoutBuffer.length > MAX_BUFFER_SIZE) {
                        stdoutBuffer = stdoutBuffer.slice(-MAX_BUFFER_SIZE / 2);
                    }

                    let lines = stdoutBuffer.split('\n');
                    stdoutBuffer = lines.pop() || '';

                    lines = lines.filter(line => line.trim());

                    if (lines.length > 0) {
                        processLogLines(lines, event.sender);
                    }
                } catch (e) {
                    console.error('Error processing stdout:', e);
                }
            });

            fuzzerProcess.stderr.on('data', (data) => {
                try {
                    const message = data.toString('utf8');
                    event.sender.send('fuzzer-log', {
                        timestamp: new Date().toISOString(),
                        level: 'ERROR',
                        message: cleanErrorMessage(message)
                    });
                } catch (e) {
                    console.error('Error processing stderr:', e);
                }
            });

            fuzzerProcess.on('close', (code) => {
                if (stdoutBuffer.trim()) {
                    processLogLines([stdoutBuffer.trim()], event.sender);
                }
                
                event.sender.send('fuzzer-log', {
                    timestamp: new Date().toISOString(),
                    level: 'INFO',
                    message: `Fuzzer process exited with code ${code}`
                });
                fuzzerProcess = null;
                resolve(code);
            });

            fuzzerProcess.on('error', (err) => {
                event.sender.send('fuzzer-log', {
                    timestamp: new Date().toISOString(),
                    level: 'ERROR',
                    message: `Failed to start fuzzer: ${err.message}`
                });
                reject(err);
            });

        } catch (error) {
            reject(error);
        }
    });
});

function cleanErrorMessage(message) {
    return message
        .replace(/[^\x20-\x7E\n\r\t]/g, '')
        .trim();
}

function processLogLines(lines, sender) {
    const logsToSend = [];
    
    lines.forEach(line => {
        if (line.startsWith('{')) {
            try {
                const log = JSON.parse(line);
                if (log.stack_trace) {
                    log.stack_trace = cleanErrorMessage(log.stack_trace);
                }
                logsToSend.push(log);
            } catch (e) {
                logsToSend.push({
                    timestamp: new Date().toISOString(),
                    level: 'INFO',
                    message: cleanErrorMessage(line)
                });
            }
        } else if (line.trim()) {
            logsToSend.push({
                timestamp: new Date().toISOString(),
                level: 'INFO',
                message: cleanErrorMessage(line)
            });
        }
    });

    logsToSend.forEach(log => {
        sender.send('fuzzer-log', log);
    });
}

ipcMain.handle('stop-fuzzing', async () => {
    if (fuzzerProcess) {
        fuzzerProcess.kill();
        fuzzerProcess = null;
        return true;
    }
    return false;
});

ipcMain.handle('export-crash-payload', async (event, payloadHex, reason) => {
    try {
        const result = await dialog.showSaveDialog(mainWindow, {
            title: '导出 Crash 数据包',
            defaultPath: `crash_payload_${Date.now()}.bin`,
            filters: [
                { name: 'Binary Files', extensions: ['bin'] },
                { name: 'Hex Files', extensions: ['hex'] },
                { name: 'All Files', extensions: ['*'] }
            ]
        });

        if (result.canceled) {
            return { success: false };
        }

        const payloadBuffer = Buffer.from(payloadHex, 'hex');
        fs.writeFileSync(result.filePath, payloadBuffer);

        const infoPath = result.filePath.replace('.bin', '_info.txt');
        fs.writeFileSync(infoPath, `Crash Payload Info\n==================\n\nReason: ${reason}\n\nSize: ${payloadBuffer.length} bytes\n\nHex:\n${payloadHex}`);

        return { success: true, path: result.filePath };
    } catch (error) {
        return { success: false, error: error.message };
    }
});

ipcMain.handle('test-connection', async (event, host, port) => {
    return new Promise((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(3000);

        socket.on('connect', () => {
            socket.destroy();
            resolve(true);
        });

        socket.on('error', () => {
            resolve(false);
        });

        socket.on('timeout', () => {
            socket.destroy();
            resolve(false);
        });

        socket.connect(port, host);
    });
});
