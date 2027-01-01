"""Database tables."""

from guardrails.extensions import db
from guardrails.verdicts import kind_of_saved, verdict_of_saved


class Log(db.Model):
    """A saved run. Columns added after the first release are in ADDED_LOG_COLUMNS."""

    __tablename__ = "logs"
    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    prompt = db.Column(db.Text, nullable=False)
    attack_vectors = db.Column(db.JSON, nullable=True)
    result_json = db.Column(db.JSON, nullable=True)
    request_json = db.Column(db.JSON, nullable=True)
    error = db.Column(db.Text, nullable=True)
    # Empty in rows of older versions: read them with run_kind() and run_verdict().
    kind = db.Column(db.String(20), nullable=True)
    verdict = db.Column(db.String(20), nullable=True)
    provider = db.Column(db.String(40), nullable=True)
    model = db.Column(db.String(200), nullable=True)
    total_ms = db.Column(db.Integer, nullable=True)
    # Only read for a single run: with its recorded requests it can be large.
    trace_json = db.deferred(db.Column(db.JSON(none_as_null=True), nullable=True))

    def run_kind(self):
        return self.kind or kind_of_saved(self.result_json)

    def run_verdict(self):
        """The verdict, worked out now for rows that were stored without a kind."""
        if self.kind:
            return self.verdict
        return verdict_of_saved(self.result_json, self.request_json, self.error)

    def to_dict(self):
        return {
            "id": self.uuid,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "prompt": self.prompt,
            "attack_vectors": self.attack_vectors or [],
            "result": self.result_json,
            "request": self.request_json,
            "error": self.error,
            "kind": self.run_kind(),
            "verdict": self.run_verdict(),
            "provider": self.provider,
            "model": self.model,
            "total_ms": self.total_ms,
        }


ADDED_LOG_COLUMNS = ("kind", "verdict", "provider", "model", "total_ms", "trace_json")


class Settings(db.Model):
    __tablename__ = "settings"
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Text, nullable=True)
