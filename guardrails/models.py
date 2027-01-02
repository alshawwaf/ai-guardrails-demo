"""Database tables."""

from guardrails.extensions import db


class Log(db.Model):
    """A saved run. Columns added after the first release are in ADDED_LOG_COLUMNS, and
    runs/upgrade.py fills them for the rows of older versions."""

    __tablename__ = "logs"
    __table_args__ = (
        db.Index("ix_logs_timestamp", "timestamp"),
        # Everything the Dashboard counts, so that it does not have to read the recorded
        # answers of every run, which are many times larger.
        db.Index("ix_logs_dashboard", "kind", "timestamp", "verdict", "provider", "model",
                 "total_ms", "inbound_ms", "model_ms", "outbound_ms", "model_status", "stopped_at"),
    )
    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    prompt = db.Column(db.Text, nullable=False)
    attack_vectors = db.Column(db.JSON, nullable=True)
    result_json = db.Column(db.JSON, nullable=True)
    request_json = db.Column(db.JSON, nullable=True)
    error = db.Column(db.Text, nullable=True)
    kind = db.Column(db.String(20), nullable=True)  # playground, benchmark or gateway
    # One of verdicts.VERDICTS, or None when the stored result does not tell.
    verdict = db.Column(db.String(20), nullable=True)
    provider = db.Column(db.String(40), nullable=True)
    model = db.Column(db.String(200), nullable=True)
    total_ms = db.Column(db.Integer, nullable=True)
    # From the trace (runs/timing.py), because reading it for every run takes too long. None
    # when the run has no such step or the step gave no answer.
    inbound_ms = db.Column(db.Integer, nullable=True)
    model_ms = db.Column(db.Integer, nullable=True)
    outbound_ms = db.Column(db.Integer, nullable=True)
    model_status = db.Column(db.String(10), nullable=True)  # status of the model step
    stopped_at = db.Column(db.String(20), nullable=True)  # id of the step that stopped the run
    # Only read for a single run: with its recorded requests it can be large.
    trace_json = db.deferred(db.Column(db.JSON(none_as_null=True), nullable=True))

    def to_dict(self):
        """The run as the API returns it, without its trace."""
        return {
            "id": self.uuid,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            # The same moment with the time zone of this server, for a browser elsewhere.
            "created_at": self.timestamp.astimezone().isoformat(timespec="seconds"),
            "prompt": self.prompt,
            "attack_vectors": self.attack_vectors or [],
            "result": self.result_json,
            "request": self.request_json,
            "error": self.error,
            "kind": self.kind,
            "verdict": self.verdict,
            "provider": self.provider,
            "model": self.model,
            "total_ms": self.total_ms,
        }


ADDED_LOG_COLUMNS = (
    "kind", "verdict", "provider", "model", "total_ms", "inbound_ms", "model_ms", "outbound_ms",
    "model_status", "stopped_at", "trace_json")


class Settings(db.Model):
    """A saved setting. secure_settings.py describes how a secret is stored."""

    __tablename__ = "settings"
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Text, nullable=True)


class SignIn(db.Model):
    """One browser that is signed in (security/sign_ins.py). Times are seconds since 1970."""

    __tablename__ = "sign_ins"
    id = db.Column(db.String(64), primary_key=True)  # a hash of the token in the cookie
    credentials = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.Integer, nullable=False)
    last_seen = db.Column(db.Integer, nullable=False)
