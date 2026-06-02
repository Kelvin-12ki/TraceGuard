# TraceGuard

TraceGuard is a lightweight SOC dashboard for small businesses. It turns security events into plain-language alerts, risk scores, and next-step actions so a small team can respond without enterprise tooling overhead.

## What this first release does

- Dark operational dashboard
- Risk score and posture summary
- Severity filtering and search
- Recent alert feed
- Incident detail panel
- Trend chart for alert volume
- Simple action suggestions for response

## Agile approach

This project is being built in small production-focused iterations.

### Sprint 1

- Build the live dashboard shell
- Add alert data model and incident table
- Add search, filters, and detail panel
- Establish the visual system and layout

### Sprint 2

- Add backend log ingestion
- Store incidents and audit events
- Add authentication for staff/admin access

### Sprint 3

- Add export/reporting
- Add playbooks and response workflows
- Add user and asset trust scoring

## Run locally

TraceGuard now uses MongoDB for persistence.

Before running it:

- Make sure MongoDB is installed and running locally
- Copy `.env.example` to `.env`
- Set strong values for `TRACEGUARD_ADMIN_PASSWORD` and `TRACEGUARD_ANALYST_PASSWORD`
- Adjust the MongoDB values if needed
- Run `npm install` once to install dependencies

Then start the app:

- Double-click `start-traceguard.bat`
- Or run `npm run launch` to start the server, then open `http://localhost:3000`

Opening `index.html` directly will load the UI, but login and API calls work best when the app is served from `http://localhost:3000`.

## Next deployment target

The frontend can be hosted on Netlify or GitHub Pages. If TraceGuard grows into a backend app, the API layer can be hosted on Render.
