"""What the routes do, without the request: connect, apply, roll back, send prompts.

A view reads and checks its input, picks the session and calls one of these modules. They
get everything they need as arguments, because a part of them runs in a background job, where
there is no Flask request."""
