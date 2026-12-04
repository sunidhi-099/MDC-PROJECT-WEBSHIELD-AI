# Database migrations

Tables are created automatically on first start (`db.create_all()`), which is enough for the demo.
To evolve the schema safely later, use Flask-Migrate (Alembic):

```bash
export FLASK_APP=run.py
flask db init          # once; creates the alembic/ folder (Migrate is configured with directory="alembic")
flask db migrate -m "describe change"
flask db upgrade
```
On Render, add `flask db upgrade` to the build command once migrations exist.
