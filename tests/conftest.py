import os

# a report step that fails is skipped in production (enrich._run); in the tests it must fail loudly
os.environ.setdefault("ENTRAPRINT_STRICT_STEPS", "1")
