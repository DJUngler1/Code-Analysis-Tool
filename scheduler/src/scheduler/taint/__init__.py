"""Taint analysis after IRIS (step 3): extract the APIs a project calls, let the
reasoning model label them as sources, sinks or sanitizers per CWE, and turn the
labels into OpenGrep taint rules. Definition: docs/taintAnalysis/README.md.
"""
