from flask import abort
from flask_login import current_user

from app.extensions import db


def owned_or_404(model, obj_id):
    """Fetch an object the current user owns (admins may view everything). 404 hides existence from others."""
    obj = db.session.get(model, obj_id)
    if obj is None or (obj.user_id != current_user.id and not current_user.is_admin):
        abort(404)
    return obj


def scan_or_404(scan_id):
    from app.models import ScanJob
    return owned_or_404(ScanJob, scan_id)
