Minimal stand-ins for the Splunk-only libraries imported by `package/bin`
(`solnlib`, `splunklib`, `splunktaucclib`). `conftest.py` puts this directory first on
`sys.path`, so the unit tests run without a Splunk installation and without `SPLUNK_HOME`.
Only the attributes used by the add-on are implemented.
