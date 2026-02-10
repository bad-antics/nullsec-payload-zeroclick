"""ZeroClick Attack Research"""
import json,hashlib
from datetime import datetime

class ZeroClickAnalyzer:
    KNOWN_ZEROCLICK={
        "FORCEDENTRY":{"cve":"CVE-2021-30860","target":"iMessage/ImageIO","vendor":"Apple",
                       "description":"NSO Group exploit via malicious PDF in iMessage","severity":"CRITICAL"},
        "BLASTDOOR_BYPASS":{"cve":"Multiple","target":"iMessage sandbox","vendor":"Apple",
                            "description":"Bypass BlastDoor sandboxing","severity":"CRITICAL"},
        "AWDL_RCE":{"cve":"CVE-2020-3843","target":"Apple Wireless Direct Link","vendor":"Apple",
                     "description":"Ian Beer's WiFi RCE requiring no user interaction","severity":"CRITICAL"},
        "WORMABLE_WIFI":{"cve":"CVE-2020-26145","target":"WiFi stack","vendor":"Multiple",
                         "description":"WiFi frame aggregation attack","severity":"HIGH"},
    }
    
    def analyze_surface(self,surface):
        relevant={}
        for name,info in self.KNOWN_ZEROCLICK.items():
            if surface.lower() in info.get("target","").lower() or surface.lower() in info.get("description","").lower():
                relevant[name]=info
        return {"surface":surface,"known_exploits":relevant,"count":len(relevant)}
    
    def assess_device(self,device_config):
        risk_score=50
        if not device_config.get("wifi_disabled_when_unused"): risk_score+=10
        if not device_config.get("bluetooth_disabled"): risk_score+=10
        if not device_config.get("airdrop_disabled"): risk_score+=10
        if not device_config.get("auto_updates"): risk_score+=15
        if device_config.get("lockdown_mode"): risk_score-=30
        return {"risk_score":min(max(risk_score,0),100),"rating":"HIGH" if risk_score>70 else "MEDIUM" if risk_score>40 else "LOW"}

class ZeroClickDefender:
    def recommend(self):
        return ["Enable Lockdown Mode (Apple devices)","Keep OS and apps updated","Disable unused wireless interfaces",
                "Turn off AirDrop when not in use","Use network-level protections","Monitor for exploitation indicators",
                "Enable automatic updates","Use VPN on untrusted networks","Reduce attack surface (disable Bluetooth when unused)"]
