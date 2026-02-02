const DEFAULT_SCHEME = "https://";

const STATIC_EXTENSIONS = new Set([
  ".js",
  ".css",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".ico",
  ".map"
]);

const FILE_EXTENSIONS = new Set([
  ".pdf",
  ".zip",
  ".sql",
  ".bak",
  ".old",
  ".tar",
  ".gz",
  ".tgz",
  ".7z",
  ".rar"
]);

const RISKY_EXTENSIONS = new Set([".bak", ".old", ".zip", ".sql"]);

const RISK_PARAM_PATTERNS = {
  id: /\b(id|user_id|account)\b/i,
  redirect: /\b(redirect|next|url)\b/i,
  file: /\b(file|path)\b/i
};

const VERB_RISK_PATTERN = /\b(delete|update|export)\b/i;

const CLASSIFIERS = [
  { tag: "api", pattern: /\/api\b/i },
  { tag: "admin", pattern: /\/(admin|manage|dashboard)\b/i },
  { tag: "auth", pattern: /\/(auth|login)\b/i },
  { tag: "upload", pattern: /\/(upload|file|media)\b/i },
  { tag: "download", pattern: /\/(download)\b/i },
  { tag: "callback", pattern: /\/(callback)\b/i }
];

const UUID_PATTERN =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/i;

const HASH_LIKE_PATTERN = /\b[a-f0-9]{16,}\b/i;

function normalizeInput(rawUrl) {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return null;
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    return trimmed;
  }

  return `${DEFAULT_SCHEME}${trimmed}`;
}

function getExtension(pathname) {
  const match = pathname.toLowerCase().match(/(\.[a-z0-9]+)$/i);
  return match ? match[1] : "";
}

function classifyPath(pathname) {
  const tags = [];
  const normalized = pathname.toLowerCase();

  for (const classifier of CLASSIFIERS) {
    if (classifier.pattern.test(normalized)) {
      tags.push(classifier.tag);
    }
  }

  const extension = getExtension(normalized);
  if (extension && STATIC_EXTENSIONS.has(extension)) {
    tags.push("static");
  }

  if (extension && FILE_EXTENSIONS.has(extension)) {
    tags.push("files");
  }

  return { tags, extension };
}

function extractParams(searchParams) {
  const counts = {};
  for (const name of searchParams.keys()) {
    counts[name] = (counts[name] ?? 0) + 1;
  }

  const params = [];
  for (const [name, value] of searchParams.entries()) {
    const isNumeric = /^\d+$/.test(value);
    const isUuid = UUID_PATTERN.test(value);
    const isHashLike = HASH_LIKE_PATTERN.test(value) && !isUuid;

    params.push({
      name,
      value,
      duplicated: counts[name] > 1,
      isNumeric,
      isUuid,
      isHashLike
    });
  }

  return params;
}

function detectRiskIndicators({ pathname, params, extension }) {
  const riskFlags = new Set();

  for (const param of params) {
    if (RISK_PARAM_PATTERNS.id.test(param.name)) {
      riskFlags.add("param:id");
    }
    if (RISK_PARAM_PATTERNS.redirect.test(param.name)) {
      riskFlags.add("param:redirect");
    }
    if (RISK_PARAM_PATTERNS.file.test(param.name)) {
      riskFlags.add("param:file_path");
    }
  }

  if (VERB_RISK_PATTERN.test(pathname)) {
    riskFlags.add("verb:risky_action");
  }

  if (extension && RISKY_EXTENSIONS.has(extension)) {
    riskFlags.add("extension:risky_file");
  }

  const riskScore = Math.min(5, riskFlags.size);

  return { riskFlags: Array.from(riskFlags), riskScore };
}

export function parseUrl(rawUrl) {
  const normalized = normalizeInput(rawUrl);
  if (!normalized) {
    return null;
  }

  try {
    const url = new URL(normalized);
    const { tags, extension } = classifyPath(url.pathname);
    const params = extractParams(url.searchParams);
    const { riskFlags, riskScore } = detectRiskIndicators({
      pathname: url.pathname,
      params,
      extension
    });

    return {
      fullUrl: rawUrl.trim(),
      normalizedUrl: url.toString(),
      host: url.host,
      path: url.pathname,
      params,
      tags,
      riskFlags,
      riskScore
    };
  } catch (error) {
    return {
      fullUrl: rawUrl.trim(),
      normalizedUrl: normalized,
      error: "Invalid URL"
    };
  }
}

export function parseUrls(urls) {
  return urls
    .map((url) => parseUrl(url))
    .filter((entry) => entry !== null);
}

export function toCsv(rows) {
  const header = [
    "full_url",
    "normalized_url",
    "host",
    "path",
    "tags",
    "risk_flags",
    "risk_score",
    "params"
  ];

  const lines = [header.join(",")];
  for (const row of rows) {
    const serializedParams = JSON.stringify(row.params ?? []);
    const serializedTags = JSON.stringify(row.tags ?? []);
    const serializedRisk = JSON.stringify(row.riskFlags ?? []);

    const values = [
      row.fullUrl ?? "",
      row.normalizedUrl ?? "",
      row.host ?? "",
      row.path ?? "",
      serializedTags,
      serializedRisk,
      row.riskScore ?? "",
      serializedParams
    ].map((value) => `"${String(value).replace(/"/g, '""')}"`);

    lines.push(values.join(","));
  }

  return lines.join("\n");
}
