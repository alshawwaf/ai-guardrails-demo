"""Database tables."""

from guardrails.extensions import db


class Log(db.Model):
    __tablename__ = "logs"
    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    prompt = db.Column(db.Text, nullable=False)
    attack_vectors = db.Column(db.JSON, nullable=True)
    result_json = db.Column(db.JSON, nullable=True)
    request_json = db.Column(db.JSON, nullable=True)
    error = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.uuid,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "prompt": self.prompt,
            "attack_vectors": self.attack_vectors or [],
            "result": self.result_json,
            "request": self.request_json,
            "error": self.error,
        }


class Settings(db.Model):
    __tablename__ = "settings"
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Text, nullable=True)
