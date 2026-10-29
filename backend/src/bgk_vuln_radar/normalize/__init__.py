"""From raw feed records to the merged vulnerability tables.

Connectors (``sources/``) only fetch and store what a feed delivers. The
functions here turn those raw records into rows of ``vulnerability``,
``vuln_metric``, ``vuln_affected``, ``kev_entry`` and ``epss_score``. They run
on the worker without internet access and can be repeated at any time over the
stored raw records (``bgk-vuln-radar normalize``), e.g. after an improvement.
"""
