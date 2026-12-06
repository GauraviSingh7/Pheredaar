# Credentials committed in source. The two values below are randomly
# generated for this fixture and are not credentials for anything.
# Deliberately provider-neutral: a value shaped like a real AWS or GitHub
# token would be flagged by GitHub push protection on every push.
SERVICE_API_TOKEN = "s6vKhwGE2WmNypIgpvvbjG0DDUy1WTV0XYlHNdMd"
SESSION_SECRET = "648f29daae950329952fb6361baac8786792e8e6ebd8e6de52fa6524530c0ccc"

# A password inside a connection string. Low entropy, so Gitleaks does not
# report it -- an honest false negative the recall number should show.
DATABASE_URL = "postgresql://appuser:hunter2hunter2@db.internal:5432/app"
