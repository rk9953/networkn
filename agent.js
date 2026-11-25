#!/usr/bin/env node
/**
 * NetworkN Local Agent v1.0
 * ============================================================
 * Runs on your OFFICE machine (Windows/Linux/Mac).
 * Performs real ICMP pings on private/LAN devices.
 * Sends results to the NetworkN cloud dashboard via WebSocket.
 * 
 * INSTALL:
 *   1. Copy this file to your office machine
 *   2. npm install ws
 *   3. Set env variables or edit CONFIG below
 *   4. node agent.js
 *
 * Windows scheduled start: schtasks or NSSM as a service
 * Linux service: systemd or pm2
 */

'use strict';

const { exec }      = require('child_process');
const WebSocket     = require('ws');
const os            = require('os');
const crypto        = require('crypto');

// ============================================================
// CONFIG — edit here or set environment variables
// ============================================================
const CONFIG = {
  // Cloud server WebSocket URL (your Render deploy)
  serverUrl:   process.env.NETWORKN_SERVER   || 'wss://networkn.onrender.com/ws',
  // Must match AGENT_SECRET on the server
  secret:      process.env.AGENT_SECRET      || 'networkn-agent-secret-change-me',
  // A unique ID for this agent (auto-generated once, then stable)
  agentId:     process.env.AGENT_ID          || generateAgentId(),
  // Human label shown in dashboard
  label:       process.env.AGENT_LABEL       || `Agent@${os.hostname()}`,
  // How often to reconnect on disconnect (ms)
  reconnectMs: parseInt(process.env.RECONNECT_MS || '5000', 10),
  // Heartbeat interval
  heartbeatMs: parseInt(process.env.HEARTBEAT_MS || '20000', 10),
  // Max devices this agent monitors (safety limit)
  maxDevices:  parseInt(process.env.MAX_DEVICES || '200', 10),
};

function generateAgentId() {
  // Try to load a persistent ID from local file
  const fs = require('fs');
  const idFile = '.agent-id';
  try {
    if (fs.existsSync(idFile)) return fs.readFileSync(idFile, 'utf8').trim();
    const id = 'agent_' + crypto.randomBytes(6).toString('hex');
    fs.writeFileSync(idFile, id);
    return id;
  } catch (e) {
    return 'agent_' + crypto.randomBytes(6).toString('hex');
  }
}

// ============================================================
// PING ENGINE (same logic as server.js)
// ============================================================
const isWindows = os.platform() === 'win32';
const inFlight  = new Set();

function sanitizeIP(ip) {
  return String(ip || '').trim().replace(/[^0-9.]/g, '');
}

function isValidIPv4(ip) {
  if (!ip) return false;
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => /^\d+$/.test(p) && Number(p) <= 255);
}

function buildPingCmd(ip, timeoutMs, packetSize) {
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  if (isWindows) return `ping -n 1 -w ${timeoutMs} -l ${packetSize} ${ip}`;
  return `ping -c 1 -W ${timeoutSec} -s ${packetSize} ${ip}`;
}

function parsePing(stdout, stderr) {
  const out = (stdout || '') + (stderr || '');
  if (out.includes('could not find host') || out.includes('Name or service not known'))
    return { status: 'down', reason: 'HOST_NOT_FOUND', latency: null, loss: 100 };
  if (out.includes('unreachable') || out.includes('No route'))
    return { status: 'unreachable', reason: 'UNREACHABLE', latency: null, loss: 100 };
  if (out.includes('timed out') || out.includes('100%'))
    return { status: 'timeout', reason: 'TIMEOUT', latency: null, loss: 100 };

  let latency = null;
  if (isWindows) {
    const m = out.match(/Average\s*=\s*(\d+)\s*ms/i) || out.match(/time[<=]\s*(\d+)\s*ms/i);
    if (m) latency = parseInt(m[1], 10);
  } else {
    const m = out.match(/time[<=]([\d.]+)\s*ms/i);
    if (m) latency = Math.round(parseFloat(m[1]));
  }

  if (latency === null) return { status: 'timeout', reason: 'NO_REPLY', latency: null, loss: 100 };

  const lossM = out.match(/(\d+)%\s*(packet\s*)?loss/i);
  const loss  = lossM ? parseInt(lossM[1], 10) : 0;
  if (loss >= 100) return { status: 'timeout', reason: 'LOSS_100', latency: null, loss: 100 };

  return { status: latency > 300 ? 'degraded' : 'up', reason: 'OK', latency, loss };
}

function pingIP(ip, timeoutMs = 2500, packetSize = 32) {
  return new Promise(resolve => {
    const cleanIp = sanitizeIP(ip);
    if (!isValidIPv4(cleanIp)) return resolve({ status: 'unknown', reason: 'INVALID_IP', latency: null, loss: 100 });
    if (inFlight.has(cleanIp)) return resolve({ status: 'unknown', reason: 'IN_FLIGHT', latency: null, loss: 0 });

    inFlight.add(cleanIp);
    const cmd = buildPingCmd(cleanIp, timeoutMs, packetSize);

    exec(cmd, { timeout: timeoutMs + 3000 }, (err, stdout, stderr) => {
      inFlight.delete(cleanIp);
      resolve(parsePing(stdout, stderr));
    });
  });
}

// ============================================================
// DEVICE LIST (pushed from server)
// ============================================================
let myDevices = new Map();  // deviceId → device config
let pingTimers = new Map(); // deviceId → timer handle

function startPinging(device) {
  const id = device.id;
  if (pingTimers.has(id)) {
    clearInterval(pingTimers.get(id));
    pingTimers.delete(id);
  }

  async function doPing() {
    const result = await pingIP(device.ip, device.timeout || 2500, device.packetSize || 32);
    sendResult(id, result);
  }

  doPing();
  const h = setInterval(doPing, device.interval || 5000);
  pingTimers.set(id, h);
}

function stopPinging(deviceId) {
  if (pingTimers.has(deviceId)) {
    clearInterval(pingTimers.get(deviceId));
    pingTimers.delete(deviceId);
  }
}

function stopAll() {
  pingTimers.forEach(h => clearInterval(h));
  pingTimers.clear();
}

// ============================================================
// WEBSOCKET CONNECTION TO SERVER
// ============================================================
let ws = null;
let heartbeatTimer = null;
let reconnectTimer = null;

function sendMsg(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

function sendResult(deviceId, result) {
  sendMsg({
    type: 'PING_RESULT',
    agentId: CONFIG.agentId,
    secret: CONFIG.secret,
    deviceId,
    result
  });
}

function connect() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }

  console.log(`[Agent] Connecting to ${CONFIG.serverUrl} ...`);

  try {
    ws = new WebSocket(CONFIG.serverUrl);
  } catch (e) {
    console.error('[Agent] WebSocket init error:', e.message);
    scheduleReconnect();
    return;
  }

  ws.on('open', () => {
    console.log(`[Agent] Connected! Registering as "${CONFIG.label}" (${CONFIG.agentId})`);
    sendMsg({
      type: 'AGENT_REGISTER',
      agentId: CONFIG.agentId,
      secret: CONFIG.secret,
      label: CONFIG.label,
      hostname: os.hostname(),
      platform: os.platform()
    });

    // Heartbeat
    heartbeatTimer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.ping();
      }
    }, CONFIG.heartbeatMs);
  });

  ws.on('message', (raw) => {
    try {
      const msg = JSON.parse(raw);
      handleServerMsg(msg);
    } catch (e) {
      console.error('[Agent] Parse error:', e.message);
    }
  });

  ws.on('close', (code, reason) => {
    console.log(`[Agent] Disconnected (${code}). Reconnecting in ${CONFIG.reconnectMs / 1000}s...`);
    if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null; }
    scheduleReconnect();
  });

  ws.on('error', (err) => {
    console.error('[Agent] Error:', err.message);
  });

  ws.on('pong', () => {
    // Server is alive
  });
}

function scheduleReconnect() {
  if (!reconnectTimer) {
    reconnectTimer = setTimeout(connect, CONFIG.reconnectMs);
  }
}

function handleServerMsg(msg) {
  switch (msg.type) {
    case 'AGENT_REGISTERED':
      console.log('[Agent] ✅ Registered successfully. Waiting for device assignments...');
      break;

    case 'AUTH_FAILED':
      console.error('[Agent] ❌ Authentication failed! Check AGENT_SECRET.');
      ws.close();
      break;

    case 'ASSIGN_DEVICES':
      // Server sends devices that belong to this agent
      console.log(`[Agent] Assigned ${(msg.devices || []).length} devices.`);
      stopAll();
      myDevices.clear();
      (msg.devices || []).forEach(device => {
        myDevices.set(device.id, device);
        startPinging(device);
        console.log(`  ▶ Monitoring: ${device.name} (${device.ip})`);
      });
      break;

    case 'ADD_DEVICE':
      if (msg.device && msg.device.agentId === CONFIG.agentId) {
        myDevices.set(msg.device.id, msg.device);
        startPinging(msg.device);
        console.log(`[Agent] Added: ${msg.device.name} (${msg.device.ip})`);
      }
      break;

    case 'REMOVE_DEVICE':
      if (myDevices.has(msg.id)) {
        stopPinging(msg.id);
        myDevices.delete(msg.id);
        console.log(`[Agent] Removed device ID ${msg.id}`);
      }
      break;

    case 'PING_NOW':
      if (msg.id === 'all') {
        myDevices.forEach((device, id) => {
          pingIP(device.ip, device.timeout, device.packetSize)
            .then(result => sendResult(id, result));
        });
      } else if (myDevices.has(msg.id)) {
        const device = myDevices.get(msg.id);
        pingIP(device.ip, device.timeout, device.packetSize)
          .then(result => sendResult(msg.id, result));
      }
      break;
  }
}

// ============================================================
// GRACEFUL SHUTDOWN
// ============================================================
function shutdown(signal) {
  console.log(`\n[Agent] ${signal} received. Shutting down...`);
  stopAll();
  if (heartbeatTimer) clearInterval(heartbeatTimer);
  if (reconnectTimer) clearTimeout(reconnectTimer);
  if (ws) ws.close();
  process.exit(0);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('uncaughtException', (err) => {
  console.error('[Agent] Uncaught exception:', err.message);
});

// ============================================================
// START
// ============================================================
console.log('╔══════════════════════════════════════════════════════╗');
console.log('║         NetworkN Local Monitoring Agent v1.0          ║');
console.log('╠══════════════════════════════════════════════════════╣');
console.log(`║  Agent ID:  ${CONFIG.agentId.padEnd(41)}║`);
console.log(`║  Label:     ${CONFIG.label.padEnd(41)}║`);
console.log(`║  Server:    ${CONFIG.serverUrl.padEnd(41)}║`);
console.log('╚══════════════════════════════════════════════════════╝\n');

connect();
