# Development Guide

## Prerequisites
- Node.js 18+
- Python 3.10+
- Docker & Docker Compose

## Starting the Infrastructure (Database)
We use Docker Compose to run a local PostgreSQL instance.
```bash
docker-compose up -d
```
This starts PostgreSQL on port `5432` with the database `campusbites`.

## Starting the Backend (FastAPI)
1. Navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Activate the virtual environment:
   - Windows: `.\venv\Scripts\activate`
   - Mac/Linux: `source venv/bin/activate`
3. Install dependencies (if not already done):
   ```bash
   pip install -r requirements.txt
   ```
4. Run the development server:
   ```bash
   fastapi dev app/main.py
   ```
The API will be available at `http://localhost:8000`.

## Starting the Frontend (Next.js)
1. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the development server:
   ```bash
   npm run dev
   ```
The app will be available at `http://localhost:3000`.

## Code Quality
- **Frontend**: Run `npm run lint` and `npx tsc --noEmit` to check types.
- **Backend**: Use `flake8`, `black`, and `mypy` (to be added) for linting and formatting.
