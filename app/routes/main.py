from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.forms.note_forms import DeleteNoteForm
from app.models.note import Note
from app.security.crypto import decrypt_note_body
from app.security.decorators import active_user_required


main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    return render_template("index.html")


@main_bp.route("/dashboard")
@login_required
@active_user_required
def dashboard():
    if current_user.is_admin:
        return redirect(url_for("admin.dashboard"))

    query_text = request.args.get("q", "", type=str).strip()
    user_notes = (
        Note.query.filter_by(owner_id=current_user.id)
        .order_by(Note.updated_at.desc())
        .all()
    )

    total_notes = len(user_notes)
    matched_notes = []
    for note in user_notes:
        plaintext, decrypted_ok = decrypt_note_body(note.body, current_user.id)
        if query_text:
            needle = query_text.lower()
            if needle not in note.title.lower() and needle not in plaintext.lower():
                continue
        matched_notes.append(
            {
                "id": note.id,
                "title": note.title,
                "preview": (
                    plaintext[:140] + ("..." if len(plaintext) > 140 else "")
                    if decrypted_ok
                    else "[Encrypted content could not be decrypted]"
                ),
                "decrypted_ok": decrypted_ok,
                "created_at": note.created_at,
                "updated_at": note.updated_at,
            }
        )

    recent_notes = matched_notes if query_text else matched_notes[:6]
    return render_template(
        "dashboard/index.html",
        total_notes=total_notes,
        notes=recent_notes,
        query_text=query_text,
        delete_form=DeleteNoteForm(),
    )
