"""The routes of the console, one module per part. :mod:`gateway_mode.routes` loads them."""

from flask import Blueprint

bp = Blueprint("gateway", "gateway_mode", url_prefix="/gateway")
