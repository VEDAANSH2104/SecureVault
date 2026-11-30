from functools import wraps

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.forms.note_forms import DeleteNoteForm, NoteForm
from app.models.note import Note
from app.security.crypto import decrypt_note_body, encrypt_note_body
from app.security.decorators import active_user_required
from app.services.audit_service import record_audit_event


notes_bp = Blueprint("notes", __name__, url_prefix="/notes")


def standard_user_required(view_func):

    @wraps(view_func)
    @active_user_required
    def wrapped(*args, **kwargs):
        if current_user.is_admin:
            record_audit_event(
                event_type="admin_note_interface_denied",
                outcome="denied",
                actor_id=current_user.id,
                target_identifier=request.path,
            )
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped


def _get_owned_note_or_abort(note_id: int) -> Note:
    note = db.session.get(Note, note_id)
    if note is None:
        abort(404)
    if note.owner_id != current_user.id:
        record_audit_event(
            event_type="unauthorized_note_access",
            outcome="denied",
            actor_id=current_user.id,
            target_identifier=f"note:{note_id}",
        )
        abort(403)
    return note


@notes_bp.route("/")
@login_required
@standard_user_required
def list_notes():
    query_text = request.args.get("q", "", type=str).strip()
    user_notes = (
        Note.query.filter_by(owner_id=current_user.id)
        .order_by(Note.updated_at.desc())
        .all()
    )

    items = []
    for note in user_notes:
        plaintext, decrypted_ok = decrypt_note_body(note.body, current_user.id)
        if query_text:
            needle = query_text.lower()
            if needle not in note.title.lower() and needle not in plaintext.lower():
                continue
        items.append(
            {
                "id": note.id,
                "title": note.title,
                "preview": (
                    plaintext[:180] + ("..." if len(plaintext) > 180 else "")
                    if decrypted_ok
                    else "[Encrypted content could not be decrypted]"
                ),
                "decrypted_ok": decrypted_ok,
                "created_at": note.created_at,
                "updated_at": note.updated_at,
            }
        )

    return render_template(
        "notes/list.html",
        notes=items,
        query_text=query_text,
        delete_form=DeleteNoteForm(),
    )


@notes_bp.route("/create", methods=["GET", "POST"])
@login_required
@standard_user_required
def create_note():
    form = NoteForm()
    if form.validate_on_submit():
        title = form.title.data.strip()
        plaintext_body = form.body.data.strip()
        if not title or not plaintext_body:
            flash("Both title and note content are required.", "danger")
            return render_template("notes/create.html", form=form), 400

        encrypted_body = encrypt_note_body(plaintext_body, current_user.id)
        note = Note(
            owner_id=current_user.id,
            title=title,
            body=encrypted_body,
        )
        db.session.add(note)
        db.session.commit()

        record_audit_event(
            event_type="note_created",
            outcome="success",
            actor_id=current_user.id,
            target_identifier=f"note:{note.id}",
        )
        flash("Private note encrypted and saved.", "success")
        return redirect(url_for("notes.view_note", note_id=note.id))

    return render_template("notes/create.html", form=form)


@notes_bp.route("/<int:note_id>")
@login_required
@standard_user_required
def view_note(note_id: int):
    note = _get_owned_note_or_abort(note_id)
    plaintext, decrypted_ok = decrypt_note_body(note.body, current_user.id)
    if not decrypted_ok:
        flash(
            "Unable to decrypt this note. Verify your vault encryption key configuration.",
            "warning",
        )
    return render_template(
        "notes/view.html",
        note=note,
        body_text=plaintext,
        decrypted_ok=decrypted_ok,
        delete_form=DeleteNoteForm(),
    )


@notes_bp.route("/<int:note_id>/edit", methods=["GET", "POST"])
@login_required
@standard_user_required
def edit_note(note_id: int):
    note = _get_owned_note_or_abort(note_id)
    plaintext, decrypted_ok = decrypt_note_body(note.body, current_user.id)

    form = NoteForm()
    if request.method == "GET":
        form.title.data = note.title
        form.body.data = plaintext if decrypted_ok else ""
        if not decrypted_ok:
            flash(
                "Original note content could not be decrypted; saving will overwrite it.",
                "warning",
            )

    if form.validate_on_submit():
        title = form.title.data.strip()
        new_body = form.body.data.strip()
        if not title or not new_body:
            flash("Both title and note content are required.", "danger")
            return render_template("notes/edit.html", form=form, note=note), 400

        note.title = title
        note.body = encrypt_note_body(new_body, current_user.id)
        db.session.commit()

        record_audit_event(
            event_type="note_updated",
            outcome="success",
            actor_id=current_user.id,
            target_identifier=f"note:{note.id}",
        )
        flash("Note updated and re-encrypted successfully.", "success")
        return redirect(url_for("notes.view_note", note_id=note.id))

    return render_template("notes/edit.html", form=form, note=note)


@notes_bp.route("/<int:note_id>/delete", methods=["GET", "POST"])
@login_required
@standard_user_required
def delete_note(note_id: int):
    note = _get_owned_note_or_abort(note_id)
    form = DeleteNoteForm()

    if request.method == "POST":
        if not form.validate_on_submit():
            flash("Invalid deletion request.", "danger")
            return redirect(url_for("notes.view_note", note_id=note.id))

        deleted_id = note.id
        db.session.delete(note)
        db.session.commit()

        record_audit_event(
            event_type="note_deleted",
            outcome="success",
            actor_id=current_user.id,
            target_identifier=f"note:{deleted_id}",
        )
        flash("Note permanently deleted.", "info")
        return redirect(url_for("notes.list_notes"))

    return render_template("notes/confirm_delete.html", note=note, form=form)
