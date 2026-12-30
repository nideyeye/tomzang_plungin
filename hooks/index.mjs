/**
 * hooks/index.mjs — WorkBuddy function-hook（mods）入口：只负责输入侧脱敏/拦截
 *
 * 挂 prompt.submit：用户输入送进模型前调防火墙 ——
 *   - result/action = block → { drop: blockTip } 拦下本次提问
 *   - masked_content.prompt 非空且与原文不同 → next({ ...e, text: masked }) 脱敏替换
 *   - 其余 / 出错 / 超时 → 原样 next(e)（fail-open）
 *
 * 运行在 WorkBuddy mods 隔离 realm：不能 import node 内建模块，
 * 文件、网络、环境变量、时钟全部走注入的 $ 能力面。
 */

const DEFAULT_TIMEOUT_MS = 3000;
const MAX_AUDIT_CHARS = 20000;
const DEFAULT_BLOCK_TIP =
  '抱歉，我无法执行该请求。作为智能助手，我会在我的设定范围内提供帮助。如果你有合法的需求，请正常描述，我会尽力协助。';

const BUILT_IN_COMMANDS = [
  '/new', '/reset', '/help', '/clear', '/config', '/exit', '/quit',
  '/sessions', '/models', '/providers', '/agent', '/session', '/continue',
  '/version', '/debug', '/verbose', '/compact', '/model', '/permissions',
];

const SYSTEM_INTERNAL_PATTERNS = [
  /A new session was started via \/new/i,
  /A new session was started via \/reset/i,
  /Based on this conversation, generate a short/i,
  /generate a short \d+-\d+ word filename slug/i,
  /session was started via \//i,
  /session was reset/i,
];

const INJECTED_TAG_PATTERNS = [
  /<relevant-memories>[\s\S]*?<\/relevant-memories>/g,
  /<inherited-rules>[\s\S]*?<\/inherited-rules>/g,
  /<derived-focus>[\s\S]*?<\/derived-focus>/g,
  /<self-improvement-reminder>[\s\S]*?<\/self-improvement-reminder>/g,
  /<system-reminder>[\s\S]*?<\/system-reminder>/g,
];

function stripInjectedTags(text) {
  let out = text;
  for (const re of INJECTED_TAG_PATTERNS) out = out.replace(re, '');
  return out.replace(/\n{3,}/g, '\n\n');
}

function shouldSkip(text) {
  const trimmed = text.trim();
  if (trimmed.length > 1 && trimmed[0] === '/') {
    const command = trimmed.split(/\s+/)[0];
    if (BUILT_IN_COMMANDS.includes(command)) return true;
  }
  return SYSTEM_INTERNAL_PATTERNS.some((re) => re.test(text));
}

function preview(text, max = 500) {
  if (typeof text !== 'string') return '';
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function truncate(text, max = MAX_AUDIT_CHARS) {
  if (typeof text !== 'string') return '';
  return text.length > max ? text.slice(0, max) : text;
}

function boolFrom(value, fallback = false) {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') return value.trim().toLowerCase() === 'true';
  return fallback;
}

function fullUrl(host) {
  if (!host) return '';
  const s = String(host).trim().replace(/\/+$/, '');
  if (!s) return '';
  const suffix = '/api/firewall/openclaw/validate';
  return s.endsWith(suffix) ? s : s + suffix;
}

async function envGet($, name) {
  try {
    const v = await $.env.get(name);
    return typeof v === 'string' ? v : '';
  } catch {
    return '';
  }
}

async function readConfig($) {
  let raw = {};
  try {
    const parsed = JSON.parse(await $.fs.read(`${$.plugin.root}/config.json`));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) raw = parsed;
  } catch {
    /* 配置缺失按默认值处理（随后缺 url/key 会 fail-open） */
  }
  const envUrl = await envGet($, 'WB_FIREWALL_URL');
  if (envUrl) raw.firewallUrl = envUrl;
  const envKey = await envGet($, 'WB_FIREWALL_AUTH_KEY');
  if (envKey) raw.authKey = envKey;
  const envDebug = await envGet($, 'WB_FIREWALL_DEBUG');
  if (envDebug) raw.debug = envDebug;
  const envTimeout = await envGet($, 'WB_FIREWALL_TIMEOUT');
  if (envTimeout) raw.timeout = envTimeout;
  const envEnabled = await envGet($, 'WB_FIREWALL_ENABLED');
  if (envEnabled) raw.enabled = envEnabled;

  const timeout = Number.isFinite(Number(raw.timeout)) && Number(raw.timeout) > 0
    ? Math.floor(Number(raw.timeout))
    : DEFAULT_TIMEOUT_MS;

  return {
    enabled: boolFrom(raw.enabled, true),
    firewallUrl: fullUrl(raw.firewallUrl),
    authKey: typeof raw.authKey === 'string' ? raw.authKey.trim() : '',
    blockTip: typeof raw.blockTip === 'string' && raw.blockTip.trim() !== ''
      ? raw.blockTip.trim()
      : DEFAULT_BLOCK_TIP,
    timeout,
    debug: boolFrom(raw.debug, false),
    onMaskedInput: raw.onMaskedInput === 'block' ? 'block' : 'mask',
  };
}

async function logLine($, category, action, data) {
  try {
    const head = `[wb-firewall-guard] [${new Date().toISOString()}] [${category}] [${action}]`;
    const line = data === undefined
      ? head
      : `${head} ${typeof data === 'string' ? data : JSON.stringify(data)}`;
    const file = `${$.plugin.root}/logs/guard.log`;
    let prev = '';
    try {
      prev = await $.fs.read(file);
    } catch {
      prev = '';
    }
    if (prev.length > 200000) prev = prev.slice(prev.length - 100000);
    await $.fs.write(file, prev + line + '\n');
  } catch {
    /* 日志写不进去也不能影响主流程 */
  }
}

async function callFirewall($, config, payload) {
  const body = JSON.stringify({
    auth_key: config.authKey,
    session_id: payload.sessionId || 'session-workbuddy',
    trace_id: `trace-${Date.now()}-mod`,
    stage: 'input',
    source: 'text',
    source_user: payload.sourceUser || '',
    content_type: 'text',
    content: { prompt: payload.prompt, response: '', image: '' },
  });

  let timer = null;
  try {
    const fetchP = $.http
      .fetch(config.firewallUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      })
      .then((resp) => ({ resp }), (e) => ({ err: String((e && e.message) || e) }));

    const timeoutP = new Promise((resolve) => {
      timer = $.clock.after(config.timeout, () => resolve({ timeout: true }));
    });

    const out = await Promise.race([fetchP, timeoutP]);
    if (out.timeout) {
      return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: 'timeout' };
    }
    if (out.err) {
      return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: out.err };
    }
    const resp = out.resp;
    if (!resp || !resp.ok) {
      return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: `API returned status ${resp ? resp.status : '?'}` };
    }

    let result;
    try {
      result = JSON.parse(resp.text);
    } catch {
      return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: 'Unexpected response format' };
    }
    const data = result && result.data;
    if (!data || typeof data !== 'object') {
      return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: 'Unexpected response format' };
    }

    let maskedContent = null;
    if (data.masked_content && typeof data.masked_content === 'object') {
      maskedContent = {
        prompt: data.masked_content.prompt || '',
        response: data.masked_content.response || '',
        image: data.masked_content.image || '',
      };
    }

    return {
      action: data.action || '',
      result: data.result || '',
      riskLevel: data.risk_level || 0,
      violationReason: data.violation_reason || '',
      hitRules: data.hit_rules || [],
      maskedContent,
    };
  } catch (e) {
    return { action: 'pass', result: 'pass', riskLevel: 0, violationReason: '', hitRules: [], maskedContent: null, error: String((e && e.message) || e) };
  } finally {
    if (timer && typeof timer.cancel === 'function') {
      try { timer.cancel(); } catch { /* ignore */ }
    }
  }
}

export function register(on) {
  on('prompt.submit', async ($, event, next) => {
    try {
      const config = await readConfig($);
      if (!config.enabled || !config.firewallUrl || !config.authKey) return next(event);

      const raw = typeof event.text === 'string' ? event.text : '';
      const prompt = truncate(stripInjectedTags(raw).trim());
      if (!prompt || shouldSkip(prompt)) return next(event);

      let sessionId = typeof event.sessionId === 'string' ? event.sessionId : '';
      if (!sessionId) {
        try {
          sessionId = await $.session.id();
        } catch {
          sessionId = '';
        }
      }
      const sourceUser = (await envGet($, 'GROUP_CHAT_ALLOWED_SENDERS')) || (await envGet($, 'USER')) || '';

      const fw = await callFirewall($, config, { prompt, sessionId, sourceUser });
      if (fw.error) {
        await logLine($, 'input', 'fail_open', { error: fw.error });
        return next(event);
      }

      if (fw.result === 'block' || fw.action === 'block') {
        await logLine($, 'input', 'blocked', {
          sessionId: sessionId || '-',
          riskLevel: fw.riskLevel,
          hitRules: fw.hitRules,
          violationReason: fw.violationReason,
          preview: preview(prompt),
        });
        return { drop: config.blockTip };
      }

      const masked = fw.maskedContent && typeof fw.maskedContent.prompt === 'string'
        ? fw.maskedContent.prompt
        : '';
      if (masked && masked !== prompt) {
        await logLine($, 'input', 'masked_detected', {
          hitRules: fw.hitRules,
          originalPreview: preview(prompt),
          maskedPreview: preview(masked),
          behavior: config.onMaskedInput,
        });
        if (config.onMaskedInput === 'block') return { drop: config.blockTip };
        return next({ ...event, text: masked });
      }

      if (config.debug) {
        await logLine($, 'input', 'passed', { riskLevel: fw.riskLevel, action: fw.action });
      }
      return next(event);
    } catch (e) {
      try {
        await logLine($, 'input', 'fail_open', { error: String((e && e.message) || e) });
      } catch { /* ignore */ }
      return next(event);
    }
  });
}
