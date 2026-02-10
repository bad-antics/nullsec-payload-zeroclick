from nullsec_payload_zeroclick.core import ZeroClickAnalyzer,ZeroClickDefender
a=ZeroClickAnalyzer()
for surface in ["WiFi","iMessage","Bluetooth"]:
    r=a.analyze_surface(surface)
    print(f"{surface}: {r['count']} known zero-click exploits")
print(f"\nDevice risk (no protections): {a.assess_device({})}")
print(f"Device risk (lockdown mode): {a.assess_device({'lockdown_mode':True})}")
