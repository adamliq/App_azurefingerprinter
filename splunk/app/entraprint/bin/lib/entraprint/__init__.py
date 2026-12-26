"""entraprint - post-sign-in behaviour fingerprinting for Microsoft Entra ID.

A cloud-identity adaptation of the PLoB (Post-Logon Behaviour) approach, fed
by the Entra ID sign-in logs that diagnostic settings stream to Event Hub:
sign-ins -> identity sessions -> signal-amplified fingerprint -> embedding ->
nearest-neighbour outlier / cluster hunting -> context-aware analyst.
"""

__version__ = "0.7.1"
