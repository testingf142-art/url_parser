# URL Parser (Static URL/Endpoint Analyzer)

Core parsing logic for the SaaS URL/endpoint analyzer MVP. This module focuses on **static analysis only** (no requests, no scanning) and returns classification tags, extracted parameters, and risk indicators.

## Usage

```js
import { parseUrls, toCsv } from "./src/index.js";

const input = [
  "https://example.com/api/users?id=123&redirect=https://foo.bar",
  "example.com/admin/download/report.pdf"
];

const results = parseUrls(input);
console.log(results);
console.log(toCsv(results));
```

## Output fields

- `tags`: `api`, `admin`, `auth`, `upload`, `download`, `callback`, `static`, `files`
- `params`: includes duplicate detection, numeric IDs, UUIDs, and hash-like values
- `riskFlags`: indicators like `param:id`, `param:redirect`, `param:file_path`, `verb:risky_action`, `extension:risky_file`
- `riskScore`: 0–5 simple score based on flag count

## Notes

- If a URL is missing a scheme, `https://` is assumed for parsing.
- Invalid inputs are returned with `error: "Invalid URL"` for UI display.
