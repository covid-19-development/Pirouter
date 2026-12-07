"""Writes the SideStore/AltStore source (source.json) for one build. Run by GitHub Actions.
usage: make_source.py <build number> <ipa path> <repo owner/name> <out>"""
import datetime, json, os, sys

build, ipa, repo, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
version = "1.0.%s" % build
tag = "app-build-%s" % build
source = {
    "name": "Pi Router",
    "identifier": "com.smileyconfigtools.pirouter.source",
    "subtitle": "Updates for the Pi Router app",
    "iconURL": "https://raw.githubusercontent.com/%s/main/ios/icon.png" % repo,
    "website": "https://github.com/%s" % repo,
    "apps": [{
        "name": "Pi Router",
        "bundleIdentifier": "com.smileyconfigtools.pirouter",
        "developerName": "Smiley config tools",
        "subtitle": "Control your Pi travel router and share 5G",
        "localizedDescription": "Shares this iPhone's 5G with the Pi travel router (by cable or over its Wi-Fi) and controls its settings.",
        "iconURL": "https://raw.githubusercontent.com/%s/main/ios/icon.png" % repo,
        "tintColor": "3DDC84",
        "versions": [{
            "version": version,
            "buildVersion": build,
            "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "localizedDescription": "Build %s." % build,
            "downloadURL": "https://github.com/%s/releases/download/%s/PiRouter.ipa" % (repo, tag),
            "size": os.path.getsize(ipa),
            "minOSVersion": "16.0",
        }],
        "appPermissions": {
            "entitlements": [],
            "privacy": {"NSLocalNetworkUsageDescription": "Connects to the Pi Router over its Wi-Fi."},
        },
    }],
    "news": [],
}
with open(out, "w") as f:
    json.dump(source, f, indent=2)
print(json.dumps(source["apps"][0]["versions"][0], indent=2))
