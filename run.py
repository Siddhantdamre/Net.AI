import sys

# api.py and dashboard.py are in the repository root (there is no app/ package).
# app.run() blocks, so the API and the dashboard are started separately:
#   python run.py api        -> Flask API on :5000
#   python run.py dashboard  -> Dash dashboard on :8050
if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "api"
    if target == "dashboard":
        from dashboard import create_dashboard
        create_dashboard().run_server(port=8050, debug=False)
    else:
        from api import create_api
        create_api().run(port=5000, debug=False)
