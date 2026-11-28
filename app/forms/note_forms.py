from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length


class NoteForm(FlaskForm):

    title = StringField(
        "Note Title",
        validators=[
            DataRequired(message="Note title cannot be empty."),
            Length(min=1, max=150, message="Title must be 150 characters or fewer."),
        ],
    )
    body = TextAreaField(
        "Note Content",
        validators=[
            DataRequired(message="Note content cannot be empty."),
            Length(
                min=1,
                max=20000,
                message="Note content must be 20,000 characters or fewer.",
            ),
        ],
    )
    submit = SubmitField("Save Note")


class DeleteNoteForm(FlaskForm):

    submit = SubmitField("Delete Permanently")
