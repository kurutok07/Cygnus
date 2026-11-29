# Dashboard (P5)

Vite + React + TypeScript, served by Caddy from the same origin as the API so
session cookies work without CORS and without tokens in localStorage.

Planned:
  npm create vite@latest . -- --template react-ts
  npm i @tanstack/react-query @tanstack/react-router tailwindcss recharts
  npx openapi-typescript http://localhost/openapi.json -o src/api/types.ts

Notes that matter when this gets built:
  - Pydantic models are the source of truth; generate TS types from OpenAPI.
  - GET /api/v1/me returns the caller's grants. <Can resource verb> renders
    buttons with a lock affordance rather than hiding them, and toasts on click.
  - The client does not fire requests it knows are denied. The server enforces
    independently and logs real 403s, because anyone hitting a denied endpoint
    outside the UI is who you want a record of.
  - The report viewer renders markdown that originated on a monitored server.
    Sanitize it. This is the one place React will not save you.
