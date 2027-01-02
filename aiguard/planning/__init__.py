"""The code behind :mod:`aiguard.plan`. Import the public names from there.

==================  =================================================================
module              what it holds
==================  =================================================================
``model``           ``PlanOptions``, ``PlanStep``, ``Plan``, ``ApplyResult``, the plan id
``options``         the names and choices the user gave
``render``          variables and secrets in templates
``resolve``         what the plan needs from the management server (read only)
``changes``         present values against planned values, and what to restore
``scripts``         gateway scripts (content moderation)
``plan_warnings``   what the user must know before approving
``build``           ``build_plan``
``execute``         single steps, for apply and for rollback
``failures``        texts for what failed and what to do next
``apply``           ``apply_plan``
``undo``            ``rollback`` and ``undo_preview``
``common``          small helpers the others share
==================  =================================================================

Names with a leading underscore are shared inside this package only.
"""
