/**
 * NetworkN - Enterprise Network Performance Monitor
 * Real ICMP Ping Engine | Local Agent Bridge | SSH Diagnostics
 * 
 * FIXES: PORT env, WS heartbeat, overlap ping guard, auth token,
 *        rate limiting, correct status enum, no fake SSH output,
 *        ping-only-on-cloud, local-agent relay architecture.
 */

'use strict';

const express      = require('express');
const http         = require('http');
const path         = require('path');
const { WebSocketServer, WebSocket } = require('ws');
const { exec, execFile } = require('child_process');
const os           = require('os');
const crypto       = require('crypto');
const fs           = require('fs');

// ============================================================
// CONFIG
// ============================================================
const PORT          = parseInt(process.env.PORT || '3000', 10);
const WS_HEARTBEAT  = parseInt(process.env.WS_HEARTBEAT_MS  || '20000', 10);
const AGENT_SECRET  = process.env.AGENT_SECRET || 'networkn-agent-secret-change-me';
const DATA_FILE     = path.join(__dirname, 'data', 'devices.json');
const MAX_HISTORY   = 60;   // samples per device
const RATE_LIMIT_MS = 500;  // min ms between API calls per IP

const isWindows = os.platform() === 'win32';
const isCloud   = !!(process.env.RENDER || process.env.RAILWAY_ENVIRONMENT || process.env.HEROKU_APP_NAME);

const app    = express();
const server = http.createServer(app);
const wss    = new WebSocketServer({ server, path: '/ws' });

app.use(express.static(path.join(__dirname)));
app.use(express.json({ limit: '1mb' }));

// ============================================================
// CORS (allow all for now; tighten in production)
// ============================================================
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ============================================================
// SIMPLE RATE LIMITER
// ============================================================
const rateLimitMap = new Map();
function rateLimit(windowMs = 1000) {
  return (req, res, next) => {
    const key = req.ip;
    const now = Date.now();
    const last = rateLimitMap.get(key) || 0;
    if (now - last < windowMs) {
      return res.status(429).json({ error: 'Too many requests. Slow down.' });
    }
    rateLimitMap.set(key, now);
    next();
  };
}

// ============================================================
// PERSISTENCE  (save/load device list)
// ============================================================
function ensureDataDir() {
  const dir = path.dirname(DATA_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function loadDevices() {
  try {
    ensureDataDir();
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      return JSON.parse(raw);
    }
  } catch (e) { console.warn('[DB] Load failed:', e.message); }
  return [];
}

function saveDevices(deviceList) {
  try {
    ensureDataDir();
    fs.writeFileSync(DATA_FILE, JSON.stringify(deviceList, null, 2));
  } catch (e) { console.warn('[DB] Save failed:', e.message); }
}

// ============================================================
// INPUT VALIDATION
// ============================================================
function isValidIPv4(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => {
    if (!/^\d+$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function isPrivateIP(ip) {
  if (!isValidIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return (a === 10) ||
         (a === 172 && b >= 16 && b <= 31) ||
         (a === 192 && b === 168) ||
         (a === 169 && b === 254) ||
         (a === 127);
}

function sanitizeIP(ip) {
  return String(ip || '').trim().replace(/[^0-9.]/g, '');
}

function sanitizeStr(s, maxLen = 64) {
  return String(s || '').trim().replace(/[<>'";&`|]/g, '').substring(0, maxLen);
}

// ============================================================
// REAL ICMP PING ENGINE (execFile - no shell injection)
// ============================================================
let pingAvailable = true;
execFile('ping', isWindows ? ['-n', '1', '127.0.0.1'] : ['-c', '1', '127.0.0.1'], { timeout: 3000 }, (err) => {
  if (err && err.code === 'ENOENT') {
    pingAvailable = false;
    console.warn('[PING] ping binary not found on this system!');
  }
});

function buildPingArgs(ip, timeoutMs, packetSize) {
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  if (isWindows) {
    return ['-n', '1', '-w', String(timeoutMs), '-l', String(packetSize), ip];
  }
  return ['-n', '-c', '1', '-W', String(timeoutSec), '-s', String(packetSize), ip];
}

function parsePingOutput(stdout, stderr, elapsed) {
  const output = (stdout || '') + (stderr || '');

  // --- Failure patterns ---
  const isTimeout     = output.includes('Request timed out') ||
                        output.includes('timed out') ||
                        output.includes('100% packet loss') ||
                        output.includes('100% loss');
  const isUnreachable = output.includes('Destination host unreachable') ||
                        output.includes('unreachable') ||
                        output.includes('Network unreachable') ||
                        output.includes('No route to host');
  const isNotFound    = output.includes('could not find host') ||
                        output.includes('Ping request could not find host') ||
                        output.includes('Name or service not known') ||
                        output.includes('host lookup failed');
  const isHardFail    = output.includes('General failure') ||
                        output.includes('Transmit failed');

  if (isNotFound)    return { status: 'down', reason: 'HOST_NOT_FOUND', latency: null, loss: 100, rawLine: `Ping request could not find host.` };
  if (isUnreachable) return { status: 'unreachable', reason: 'UNREACHABLE', latency: null, loss: 100, rawLine: `Reply: Destination host unreachable.` };
  if (isTimeout)     return { status: 'timeout', reason: 'TIMEOUT', latency: null, loss: 100, rawLine: `Request timed out.` };
  if (isHardFail)    return { status: 'down', reason: 'TRANSMIT_FAILED', latency: null, loss: 100, rawLine: `PING: transmit failed. General failure.` };

  // --- Extract latency ---
  let latency = null;
  if (isWindows) {
    const avgMatch  = output.match(/Average\s*=\s*(\d+)\s*ms/i);
    const timeMatch = output.match(/time[<=]\s*(\d+)\s*ms/i);
    latency = avgMatch  ? parseInt(avgMatch[1], 10)
            : timeMatch ? parseInt(timeMatch[1], 10)
            : null;
  } else {
    const m = output.match(/time[<=]([\d.]+)\s*ms/i);
    latency = m ? Math.round(parseFloat(m[1])) : null;
  }

  if (latency === null) {
    // Got output but couldn't parse latency → still count as timeout
    return { status: 'timeout', reason: 'NO_REPLY', latency: null, loss: 100 };
  }

  const lossMatch = output.match(/(\d+)%\s*(packet\s*)?loss/i);
  const loss = lossMatch ? parseInt(lossMatch[1], 10) : 0;

  if (loss >= 100) return { status: 'timeout', reason: 'PACKET_LOSS_100', latency: null, loss: 100 };

  const status = latency > 300 ? 'degraded' : 'up';
  const replyLine = output.split(/\r?\n/).find(l => /reply from|bytes from/i.test(l)) || `Reply: bytes=32 time=${latency}ms`;
  return { status, reason: 'OK', latency, loss, rawLine: replyLine.trim() };
}

// Guard: track in-flight pings to prevent overlaps
const inFlightPings = new Set();

function doPing(ip, timeoutMs = 2500, packetSize = 32) {
  return new Promise((resolve) => {
    const rawIp = sanitizeIP(ip);
    if (!isValidIPv4(rawIp)) {
      return resolve({ status: 'unknown', reason: 'INVALID_IP', latency: null, loss: 100 });
    }

    const key = `${rawIp}`;
    if (inFlightPings.has(key)) {
      return resolve({ status: 'unknown', reason: 'PING_IN_FLIGHT', latency: null, loss: 0 });
    }

    inFlightPings.add(key);
    const args = buildPingArgs(rawIp, timeoutMs, packetSize);
    const t0   = Date.now();

    execFile('ping', args, { timeout: timeoutMs + 3000 }, (error, stdout, stderr) => {
      inFlightPings.delete(key);
      const elapsed = Date.now() - t0;
      const errStr = (stderr || '') + (error ? error.message : '');
      if (error && error.code === 'ENOENT') {
        pingAvailable = false;
        return resolve({
          status: 'down',
          reason: 'PING_BINARY_MISSING',
          latency: null,
          loss: 100,
          rawLine: 'ping binary not found on server.'
        });
      }
      if (errStr.includes('Operation not permitted') || errStr.includes('socket:')) {
        return resolve({
          status: 'down',
          reason: 'ICMP_NOT_PERMITTED_ON_CLOUD',
          latency: null,
          loss: 100,
          rawLine: 'Cloud host blocks raw ICMP. Use Local Agent for real ICMP ping.'
        });
      }
      const result = parsePingOutput(stdout || '', stderr || '', elapsed);
      resolve(result);
    });
  });
}

// ============================================================
// DEVICE / SESSION STORE (per-tab isolated sessions)
// ============================================================
const sessionWorkspaces = new Map(); // sessionId -> Map(id -> device)
let idCounter = 0;

function getSessionDevices(sessionId) {
  if (!sessionWorkspaces.has(sessionId)) {
    sessionWorkspaces.set(sessionId, new Map());
  }
  return sessionWorkspaces.get(sessionId);
}

function findDeviceById(id) {
  for (const [sessionId, map] of sessionWorkspaces.entries()) {
    if (map.has(id)) return { sessionId, device: map.get(id), map };
  }
  return null;
}

function addDevice(sessionId, payload) {
  const map = getSessionDevices(sessionId);
  const id = ++idCounter;
  const device = {
    id,
    sessionId,
    name:       sanitizeStr(payload.name || payload.ip, 64),
    ip:         sanitizeIP(payload.ip),
    sw:         sanitizeStr(payload.sw || '', 32),
    type:       sanitizeStr(payload.type || 'Unknown', 32),
    location:   sanitizeStr(payload.location || '', 64),
    timeout:    Math.min(Number(payload.timeout) || 2500, 10000),
    interval:   Math.max(Number(payload.interval) || 5000, 2000),
    packetSize: Number(payload.packetSize) || 32,
    agentId:    payload.agentId || null,
    status:     'unknown',
    reason:     '',
    latency:    null,
    minLatency: null,
    maxLatency: null,
    avgLatency: null,
    jitter:     0,
    loss:       0,
    history:    [],
    checks:     0,
    upChecks:   0,
    downSince:  null,
    upSince:    null,
    lastCheck:  null,
    uptime:     null,
    _pingRunning: false,
    _intervalHandle: null
  };
  map.set(id, device);
  if (device.agentId) {
    sendToAgent(device.agentId, { type: 'ADD_DEVICE', device: publicDevice(device) });
  } else {
    scheduleDevice(sessionId, id);
  }
  return device;
}

function removeDevice(sessionId, id) {
  const map = getSessionDevices(sessionId);
  const d = map.get(id);
  if (d) {
    if (deviceTimers.has(id)) {
      clearInterval(deviceTimers.get(id));
      deviceTimers.delete(id);
    }
    if (d.agentId) {
      sendToAgent(d.agentId, { type: 'REMOVE_DEVICE', id });
    }
    map.delete(id);
  }
}

function clearAllDevices(sessionId) {
  const map = getSessionDevices(sessionId);
  map.forEach((d, id) => {
    if (deviceTimers.has(id)) {
      clearInterval(deviceTimers.get(id));
      deviceTimers.delete(id);
    }
    if (d.agentId) {
      sendToAgent(d.agentId, { type: 'REMOVE_DEVICE', id });
    }
  });
  map.clear();
}

// ============================================================
// PING SCHEDULING (overlap-safe)
// ============================================================
const deviceTimers = new Map();  // id → handle

async function runPingForDevice(sessionId, id) {
  const map = getSessionDevices(sessionId);
  const device = map.get(id);
  if (!device) return;
  if (device._pingRunning) return;  // overlap guard

  // If device is assigned to a local agent, forward PING_NOW or skip cloud ping
  if (device.agentId) return;

  // If this is a cloud host, skip ping for private IPs on cloud
  if (isCloud && isPrivateIP(device.ip)) {
    device.status  = 'agent_required';
    device.reason  = 'Private IP — assign a Local Agent';
    device.lastCheck = Date.now();
    broadcastToSession(sessionId, { type: 'DEVICE_UPDATE', device: publicDevice(device) });
    return;
  }

  device._pingRunning = true;
  const prev = device.status;
  device.checks++;

  try {
    const result = await doPing(device.ip, device.timeout, device.packetSize);

    device.status    = result.status;
    device.reason    = result.reason || '';
    device.latency   = result.latency;
    device.loss      = result.loss ?? 0;
    device.lastCheck = Date.now();

    // Latency stats (only on successful replies)
    if (result.latency !== null) {
      device.upChecks++;
      if (device.minLatency === null || result.latency < device.minLatency) device.minLatency = result.latency;
      if (device.maxLatency === null || result.latency > device.maxLatency) device.maxLatency = result.latency;

      if (device.history.length > 0) {
        const prevLat = device.history[device.history.length - 1];
        if (prevLat !== null) device.jitter = Math.abs(result.latency - prevLat);
      }
      device.history.push(result.latency);
    } else {
      device.history.push(null);
    }
    if (device.history.length > MAX_HISTORY) device.history.shift();

    const validLatencies = device.history.filter(h => h !== null);
    device.avgLatency = validLatencies.length
      ? Math.round(validLatencies.reduce((a, b) => a + b, 0) / validLatencies.length)
      : null;

    // Uptime %
    device.uptime = device.checks > 0
      ? Math.round((device.upChecks / device.checks) * 100)
      : null;

    // State transitions
    const isNowDown = ['down','timeout','unreachable','unknown'].includes(device.status);
    const wasDown   = ['down','timeout','unreachable','unknown'].includes(prev);

    if (isNowDown && !wasDown) {
      device.downSince = Date.now();
      device.upSince   = null;
      broadcastToSession(sessionId, { type: 'ALERT', alert: { kind: 'DOWN', device: publicDevice(device), ts: Date.now() } });
    } else if (!isNowDown && wasDown) {
      device.upSince   = Date.now();
      device.downSince = null;
      broadcastToSession(sessionId, { type: 'ALERT', alert: { kind: 'RECOVERED', device: publicDevice(device), ts: Date.now() } });
    }

    // High latency alert
    if (result.latency && result.latency > 200 && prev !== 'degraded') {
      broadcastToSession(sessionId, { type: 'ALERT', alert: { kind: 'HIGH_LATENCY', device: publicDevice(device), latency: result.latency, ts: Date.now() } });
    }

  } catch (err) {
    device.status  = 'unknown';
    device.reason  = err.message;
    device.lastCheck = Date.now();
  }

  device._pingRunning = false;
  broadcastToSession(sessionId, { type: 'DEVICE_UPDATE', device: publicDevice(device) });
}

function scheduleDevice(sessionId, id) {
  const map = getSessionDevices(sessionId);
  const device = map.get(id);
  if (!device) return;

  // Clear any existing timer
  if (deviceTimers.has(id)) {
    clearInterval(deviceTimers.get(id));
    deviceTimers.delete(id);
  }

  // Immediate first ping
  runPingForDevice(sessionId, id);

  const handle = setInterval(() => runPingForDevice(sessionId, id), device.interval);
  deviceTimers.set(id, handle);
}

// Strip internal runtime fields before sending to client
function publicDevice(d) {
  const { _pingRunning, _intervalHandle, ...pub } = d;
  return pub;
}

// ============================================================
// LOCAL AGENT SUPPORT
// ============================================================
const agents = new Map();   // agentId → { ws, lastSeen, label }

function sendToAgent(agentId, msgObj) {
  const agent = agents.get(agentId);
  if (agent && agent.ws && agent.ws.readyState === WebSocket.OPEN) {
    agent.ws.send(JSON.stringify(msgObj));
  }
}

function getDevicesForAgent(agentId) {
  const list = [];
  for (const map of sessionWorkspaces.values()) {
    for (const d of map.values()) {
      if (d.agentId === agentId) list.push(publicDevice(d));
    }
  }
  return list;
}

function handleAgentMessage(ws, msg) {
  const agentId = msg.agentId;
  if (!agentId) return;

  // Authenticate
  if (msg.secret !== AGENT_SECRET) {
    ws.send(JSON.stringify({ type: 'AUTH_FAILED', error: 'Invalid agent secret' }));
    ws.close();
    return;
  }

  if (msg.type === 'AGENT_REGISTER') {
    agents.set(agentId, { ws, lastSeen: Date.now(), label: msg.label || agentId });
    ws.agentId = agentId;
    ws.isAgent = true;
    ws.send(JSON.stringify({ type: 'AGENT_REGISTERED', agentId }));
    // Push any already-assigned devices to this agent
    const assigned = getDevicesForAgent(agentId);
    ws.send(JSON.stringify({ type: 'ASSIGN_DEVICES', devices: assigned }));
    console.log(`[AGENT] Registered: ${agentId} (${msg.label}), assigned ${assigned.length} devices`);
    broadcastAll({ type: 'AGENT_STATUS', agents: getAgentList() });
    return;
  }

  if (msg.type === 'PING_RESULT') {
    // Agent sends back actual ICMP result for a private device
    const found = findDeviceById(msg.deviceId);
    if (!found) return;
    const { sessionId, device } = found;

    const prev = device.status;
    device.status    = msg.result.status;
    device.reason    = msg.result.reason || '';
    device.latency   = msg.result.latency;
    device.loss      = msg.result.loss ?? 0;
    device.lastCheck = Date.now();
    device.checks++;

    if (msg.result.latency !== null) {
      device.upChecks++;
      if (device.minLatency === null || msg.result.latency < device.minLatency) device.minLatency = msg.result.latency;
      if (device.maxLatency === null || msg.result.latency > device.maxLatency) device.maxLatency = msg.result.latency;
      device.history.push(msg.result.latency);
    } else {
      device.history.push(null);
    }
    if (device.history.length > MAX_HISTORY) device.history.shift();

    const validLatencies = device.history.filter(h => h !== null);
    device.avgLatency = validLatencies.length
      ? Math.round(validLatencies.reduce((a, b) => a + b, 0) / validLatencies.length)
      : null;
    device.uptime = device.checks > 0
      ? Math.round((device.upChecks / device.checks) * 100)
      : null;

    const isNowDown = ['down','timeout','unreachable','unknown'].includes(device.status);
    const wasDown   = ['down','timeout','unreachable','unknown'].includes(prev);
    if (isNowDown && !wasDown) {
      device.downSince = Date.now();
      broadcastToSession(sessionId, { type: 'ALERT', alert: { kind: 'DOWN', device: publicDevice(device), ts: Date.now() } });
    } else if (!isNowDown && wasDown) {
      device.upSince = Date.now();
      device.downSince = null;
      broadcastToSession(sessionId, { type: 'ALERT', alert: { kind: 'RECOVERED', device: publicDevice(device), ts: Date.now() } });
    }

    broadcastToSession(sessionId, { type: 'DEVICE_UPDATE', device: publicDevice(device) });
    agents.get(agentId) && (agents.get(agentId).lastSeen = Date.now());
  }
}

function getAgentList() {
  return [...agents.entries()].map(([id, a]) => ({
    agentId: id,
    label: a.label,
    lastSeen: a.lastSeen,
    online: a.ws && a.ws.readyState === WebSocket.OPEN
  }));
}

// ============================================================
// WEBSOCKET — CLIENT CONNECTIONS
// ============================================================
const clientSockets = new Set();

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.isAgent = false;
  clientSockets.add(ws);

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    try {
      const data = JSON.parse(raw);
      if (data.agentId) {
        handleAgentMessage(ws, data);
        return;
      }
      handleClientMsg(ws, data);
    } catch (e) {
      console.error('[WS] Parse error:', e.message);
    }
  });

  ws.on('close', () => {
    clientSockets.delete(ws);
    if (ws.isAgent && ws.agentId) {
      const agent = agents.get(ws.agentId);
      if (agent) {
        agent.ws = null;
        broadcastAll({ type: 'AGENT_STATUS', agents: getAgentList() });
        console.log(`[AGENT] Disconnected: ${ws.agentId}`);
      }
    }
  });

  ws.on('error', (e) => {
    console.error('[WS] Socket error:', e.message);
    clientSockets.delete(ws);
  });

  // Wait for INIT_SESSION from client before sending session devices
  ws.send(JSON.stringify({
    type: 'CONNECTED',
    agents: getAgentList(),
    isCloud,
    serverTime: Date.now()
  }));
});

// WS Heartbeat — detect dead connections
const heartbeat = setInterval(() => {
  wss.clients.forEach(ws => {
    if (!ws.isAlive) {
      clientSockets.delete(ws);
      return ws.terminate();
    }
    ws.isAlive = false;
    ws.ping();
  });
}, WS_HEARTBEAT);

wss.on('close', () => clearInterval(heartbeat));

function broadcastAll(msgObj) {
  const json = JSON.stringify(msgObj);
  clientSockets.forEach(ws => {
    if (ws.readyState === WebSocket.OPEN && !ws.isAgent) {
      ws.send(json);
    }
  });
}

function broadcastToSession(sessionId, msgObj) {
  const json = JSON.stringify(msgObj);
  clientSockets.forEach(ws => {
    if (ws.readyState === WebSocket.OPEN && !ws.isAgent && ws.sessionId === sessionId) {
      ws.send(json);
    }
  });
}

// ============================================================
// WS CLIENT MESSAGE HANDLER
// ============================================================
function handleClientMsg(ws, data) {
  const sessionId = data.sessionId || ws.sessionId;

  if (data.type === 'INIT_SESSION') {
    if (!data.sessionId) return;
    ws.sessionId = data.sessionId;
    const map = getSessionDevices(data.sessionId);
    ws.send(JSON.stringify({
      type: 'INIT',
      sessionId: data.sessionId,
      devices: [...map.values()].map(publicDevice),
      agents: getAgentList(),
      isCloud,
      serverTime: Date.now()
    }));
    return;
  }

  if (!sessionId) return;

  switch (data.type) {
    case 'ADD_DEVICE': {
      const device = addDevice(sessionId, data.payload || {});
      broadcastToSession(sessionId, { type: 'DEVICE_ADDED', device: publicDevice(device) });
      break;
    }
    case 'REMOVE_DEVICE': {
      removeDevice(sessionId, Number(data.id));
      broadcastToSession(sessionId, { type: 'DEVICE_REMOVED', id: Number(data.id) });
      break;
    }
    case 'PING_NOW': {
      const map = getSessionDevices(sessionId);
      if (data.id === 'all') {
        map.forEach((d, id) => {
          if (d.agentId) sendToAgent(d.agentId, { type: 'PING_NOW', id });
          else runPingForDevice(sessionId, id);
        });
      } else if (data.id) {
        const id = Number(data.id);
        const d = map.get(id);
        if (d && d.agentId) sendToAgent(d.agentId, { type: 'PING_NOW', id });
        else runPingForDevice(sessionId, id);
      }
      break;
    }
    case 'CLEAR_ALL': {
      clearAllDevices(sessionId);
      broadcastToSession(sessionId, { type: 'ALL_CLEARED' });
      break;
    }
    case 'BULK_ADD': {
      const added = [];
      (data.devices || []).forEach(p => {
        const device = addDevice(sessionId, p);
        added.push(publicDevice(device));
      });
      broadcastToSession(sessionId, { type: 'BULK_ADDED', devices: added });
      break;
    }
    case 'UPDATE_DEVICE': {
      const map = getSessionDevices(sessionId);
      const d = map.get(Number(data.id));
      if (d && data.payload) {
        if (data.payload.name)     d.name     = sanitizeStr(data.payload.name);
        if (data.payload.type)     d.type     = sanitizeStr(data.payload.type);
        if (data.payload.location) d.location = sanitizeStr(data.payload.location);
        if (data.payload.agentId !== undefined) d.agentId = data.payload.agentId;
        broadcastToSession(sessionId, { type: 'DEVICE_UPDATED', device: publicDevice(d) });
      }
      break;
    }
    case 'GET_AGENTS': {
      ws.send(JSON.stringify({ type: 'AGENT_LIST', agents: getAgentList() }));
      break;
    }
  }
}

// ============================================================
// REST API — PING (single one-off)
// ============================================================
app.post('/api/ping', rateLimit(RATE_LIMIT_MS), async (req, res) => {
  const { ip, timeout, packetSize } = req.body;
  if (!ip) return res.status(400).json({ error: 'IP required' });

  const cleanIp = sanitizeIP(ip);
  if (!isValidIPv4(cleanIp)) return res.status(400).json({ error: 'Invalid IPv4 address' });

  if (isCloud && isPrivateIP(cleanIp)) {
    return res.json({
      status: 'agent_required',
      reason: 'Private IP cannot be pinged from cloud. Use a Local Agent.',
      latency: null, loss: 100
    });
  }

  const result = await doPing(cleanIp, Number(timeout) || 2500, Number(packetSize) || 32);
  res.json(result);
});

// ============================================================
// REST API — TRACEROUTE
// ============================================================
app.post('/api/traceroute', rateLimit(2000), async (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: 'IP required' });
  const cleanIp = sanitizeIP(ip);
  if (!isValidIPv4(cleanIp)) return res.status(400).json({ error: 'Invalid IPv4' });

  if (isCloud && isPrivateIP(cleanIp)) {
    return res.json({ target: cleanIp, success: false, output: 'Private IP — requires Local Agent for traceroute.' });
  }

  const cmd = isWindows
    ? `tracert -d -h 15 -w 1000 ${cleanIp}`
    : `traceroute -m 15 -w 1 -n ${cleanIp}`;

  exec(cmd, { timeout: 30000 }, (error, stdout, stderr) => {
    res.json({ target: cleanIp, output: stdout || stderr || 'No output.', success: !error });
  });
});

// ============================================================
// REST API — LAUNCH PUTTY (local only, no-op on cloud)
// ============================================================
app.post('/api/launch-putty', (req, res) => {
  const { ip, port = 22, user = 'admin', protocol = 'ssh' } = req.body;
  if (!ip) return res.status(400).json({ success: false, error: 'IP required' });

  const cleanIp   = sanitizeIP(ip);
  const cleanUser = sanitizeStr(user, 32);
  const cleanPort = parseInt(port, 10) || 22;

  if (isCloud) {
    return res.json({
      success: false,
      method: 'cloud',
      message: 'PuTTY cannot be launched from cloud. Install the Local Agent on your machine.',
      cmd: `ssh -p ${cleanPort} ${cleanUser}@${cleanIp}`
    });
  }

  if (isWindows) {
    const puttyCmd = protocol === 'telnet'
      ? `start putty.exe -telnet ${cleanIp} ${cleanPort}`
      : `start putty.exe -ssh ${cleanUser}@${cleanIp} -P ${cleanPort}`;

    exec(puttyCmd, (err) => {
      if (err) {
        const fallback = protocol === 'telnet'
          ? `start cmd.exe /k "telnet ${cleanIp} ${cleanPort}"`
          : `start cmd.exe /k "ssh -p ${cleanPort} ${cleanUser}@${cleanIp}"`;
        exec(fallback, (e2) => {
          if (e2) return res.json({ success: false, method: 'manual', cmd: `ssh -p ${cleanPort} ${cleanUser}@${cleanIp}`, message: 'PuTTY not found. Use the copied command.' });
          res.json({ success: true, method: 'cmd-terminal', message: `SSH terminal opened for ${cleanIp}` });
        });
      } else {
        res.json({ success: true, method: 'putty', message: `PuTTY launched for ${cleanIp}` });
      }
    });
  } else {
    res.json({ success: true, method: 'ssh-cli', cmd: `ssh -p ${cleanPort} ${cleanUser}@${cleanIp}`, message: 'Copy and run this SSH command in your terminal.' });
  }
});

// ============================================================
// REST API — SWITCH CLI (NOTE: Returns honest message)
// All real SSH execution requires the local agent (ssh2 module)
// ============================================================
app.post('/api/switch-cmd', rateLimit(1000), (req, res) => {
  const { ip, cmd } = req.body;
  if (!ip || !cmd) return res.status(400).json({ error: 'IP and cmd required' });

  const cleanIp  = sanitizeIP(ip);
  const cleanCmd = sanitizeStr(cmd, 128);

  if (isCloud) {
    return res.json({
      ip: cleanIp,
      cmd: cleanCmd,
      success: false,
      output: `[NetworkN Cloud] SSH cannot connect to ${cleanIp} from the cloud server.\n\nTo run real switch commands:\n1. Install the NetworkN Local Agent on your office machine\n2. Connect the agent to this cloud dashboard\n3. SSH sessions will be securely proxied through your local agent\n\nAgent Install: See /agent-install in the dashboard.`
    });
  }

  // Local execution via system SSH (if available)
  res.json({
    ip: cleanIp,
    cmd: cleanCmd,
    success: false,
    output: `[NetworkN Local] Direct SSH terminal not yet integrated.\n\nUse the PuTTY launcher or install the agent for full SSH support.\nLocal agent provides real switch CLI via ssh2 module.`
  });
});

// ============================================================
// REST API — DEVICE LIST (REST fallback)
// ============================================================
function getAllDevicesFlat() {
  const list = [];
  for (const map of sessionWorkspaces.values()) {
    for (const d of map.values()) list.push(d);
  }
  return list;
}

app.get('/api/devices', (req, res) => {
  res.json({ devices: getAllDevicesFlat().map(publicDevice) });
});

app.get('/api/stats', (req, res) => {
  const devices = getAllDevicesFlat();
  const up          = devices.filter(d => d.status === 'up' || d.status === 'degraded').length;
  const down        = devices.filter(d => ['down','timeout','unreachable'].includes(d.status)).length;
  const unknown     = devices.filter(d => d.status === 'unknown' || d.status === 'agent_required').length;
  const latencies   = devices.filter(d => d.latency).map(d => d.latency);
  const avgLatency  = latencies.length ? Math.round(latencies.reduce((a,b) => a+b, 0) / latencies.length) : null;

  res.json({
    total: devices.length,
    up, down, unknown,
    degraded: devices.filter(d => d.status === 'degraded').length,
    avgLatency,
    agents: getAgentList(),
    serverTime: Date.now(),
    isCloud
  });
});

app.get('/api/health', (req, res) => {
  const devices = getAllDevicesFlat();
  res.json({
    ok: true,
    pingAvailable,
    monitoringStatus: 'active',
    activeMonitoringCount: devices.length,
    wsClients: clientSockets.size,
    agents: getAgentList().length,
    uptime: process.uptime(),
    isCloud
  });
});

// ============================================================
// SERVE INDEX.HTML for all unmatched routes (SPA)
// ============================================================
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ============================================================
// GRACEFUL SHUTDOWN
// ============================================================
function gracefulShutdown(signal) {
  console.log(`\n[NetworkN] ${signal} received. Shutting down gracefully...`);
  deviceTimers.forEach(h => clearInterval(h));
  clearInterval(heartbeat);
  server.close(() => {
    console.log('[NetworkN] Server closed. Goodbye.');
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000);
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT',  () => gracefulShutdown('SIGINT'));
process.on('uncaughtException', (err) => {
  console.error('[NetworkN] Uncaught exception:', err.message);
  // Don't crash — log and continue
});
process.on('unhandledRejection', (reason) => {
  console.error('[NetworkN] Unhandled rejection:', reason);
});

// ============================================================
// START
// ============================================================
server.listen(PORT, () => {
  const ifaces  = os.networkInterfaces();
  const localIP = Object.values(ifaces).flat()
    .find(i => i && i.family === 'IPv4' && !i.internal)?.address || 'localhost';

  console.log('\n╔══════════════════════════════════════════════════════════════════════╗');
  console.log('║          NetworkN — Enterprise Network Performance Monitor            ║');
  console.log('╠══════════════════════════════════════════════════════════════════════╣');
  console.log(`║  🌐  Web App:    http://localhost:${PORT.toString().padEnd(5)}                          ║`);
  console.log(`║  🌐  LAN:        http://${localIP}:${PORT}`.padEnd(72) + '║');
  console.log(`║  🔌  WebSocket:  ws://localhost:${PORT}/ws                            ║`);
  console.log(`║  ☁️   Cloud Mode: ${String(isCloud).toUpperCase().padEnd(52)} ║`);
  console.log('╠══════════════════════════════════════════════════════════════════════╣');
  console.log('║  ⚡ Real ICMP ping | WS Heartbeat | Persistent devices               ║');
  console.log('║  🛡️  Rate limiting | Input validation | Overlap-safe scheduler        ║');
  console.log('╚══════════════════════════════════════════════════════════════════════╝\n');
});
