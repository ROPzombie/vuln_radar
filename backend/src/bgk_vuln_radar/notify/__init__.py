"""E-mail: the weekday digest and the mails about new P1 findings (docs/PLAN.md, section 7).

Nobody gets mail without asking for it (``recipients.py``). What a mail reports
comes from the news the matching records (``finding_event``); ``report.py``
gathers and words it, ``mail.py`` talks to the SMTP relay, ``send.py`` decides
what is due and logs what was sent (``mail_log``). Sending runs on
worker-egress, the container that may reach the relay.
"""
