# Deployment

For local development, create a PostgreSQL database, copy `backend/.env.example` to `backend/.env`, install `backend/requirements.txt`, then run `python backend/run.py`. Run the frontend with `npm install` and `npm run dev` from `frontend`, setting `VITE_API_URL` when the API is not on `http://localhost:5000/api`. The frontend template is `frontend/.env.example`.

Render deployment is defined in `render.yaml`. Set `CLOUDGUARD_AWS_ACCOUNT_ID` to the 12-digit account hosting the API, and provide the backend's AWS host identity through Render's secret environment settings or an AWS workload/OIDC integration. Set `VITE_API_URL` to the public API URL. `CLOUDGUARD_EXTERNAL_ID` is retained for deployment compatibility, but connection setup generates a unique external ID per customer connection.

Never set customer access keys. Customer access is exclusively through the cross-account IAM role described in `docs/aws-role.md`.