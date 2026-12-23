# SafeScope Frontend

Presentation layer for the **SafeScope** URL security analysis platform.

## Planned Technology Stack

- React.js with TypeScript
- Vite
- Tailwind CSS
- Axios (centralized API client)
- React Router
- Recharts (risk distribution and network visualizations)
- Lucide React (icons)
- Vitest (unit/component testing)

## Directory Structure

| Path | Responsibility |
| --- | --- |
| `src/api/` | Typed Axios client and versioned `/api/v1` endpoint wrappers |
| `src/components/` | Reusable UI components (charts, status badges, tables, cards) |
| `src/pages/` | Route-level views (Dashboard, Scan History, Investigation Detail) |
| `src/types/` | TypeScript interfaces matching backend Pydantic schemas |
| `src/hooks/` | Reusable React hooks (polling, query state, formatting) |
| `src/utils/` | Pure helper functions (formatting, safe URL display, sanitization) |

## Boundaries & Security Rules

- Separate API communication (`src/api/`) from UI components.
- Avoid unnecessary `any`; define explicit interfaces for API payloads and component props.
- Handle **loading**, **empty**, and **error** states on every data-driven view.
- Treat all scanned page titles, URLs, headers, DOM snippets, and redirects as **untrusted input**; never render untrusted HTML via `dangerouslySetInnerHTML`.
- Never place secrets, tokens, or API keys in `VITE_*` environment variables (they are bundled client-side).

## Current Status

**Stage 0 (Foundation):** Directory skeleton and `.env.example` created only. No dependencies installed and no UI implemented yet. Planned for **Stage 6**.
