"""Example IAIso Layer 0 plugin. Copy this shape into sprint-battle / dsmart-dev / atlas-forge:
give each a register(registry) that maps its own API onto the four governor hooks."""

def register(reg):
    # Veto admission (e.g., sprint-battle could block a principal that failed a gate).
    def admit_check(principal, domain, env_id, ctx):
        if principal == "blocked-by-example-plugin":
            return "example_denied"
        return None
    reg.on_admit(admit_check)

    # Contribute extra pressure (e.g., dsmart-dev could fold in its own risk score).
    def pressure(env_id, host):
        return 0.0

    reg.add_pressure(pressure)

    # Observe lifecycle (e.g., atlas-forge could record grant/quarantine in its own ledger).
    def lifecycle(event, env_id, info):
        pass

    reg.on_lifecycle(lifecycle)

    # Receive every audit event (e.g., forward to a component's own SIEM).
    def on_event(kind, data):
        pass

    reg.on_event(on_event)
