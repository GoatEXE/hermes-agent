"""Native release admission must reject missing, stale and wrong-identity app seals."""
import plistlib
import shutil
import subprocess

import pytest

from scripts.fork_release import smoke


@pytest.fixture
def native_app(tmp_path):
    app = tmp_path / "Preview.app"
    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    (contents / "Helpers").mkdir()
    shutil.copyfile("/usr/bin/true", contents / "MacOS/Preview")
    shutil.copyfile("/usr/bin/false", contents / "Helpers/Worker")
    (contents / "Resources/settings.json").write_text('{"preview":true}\n')
    (contents / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.example.preview",
        "CFBundleExecutable": "Preview",
        "CFBundleName": "Preview",
        "CFBundlePackageType": "APPL",
    }))
    return app


@pytest.mark.platforms("macos")
def test_macos_admission_accepts_adhoc_seal_and_rejects_mutated_resource(native_app):
    subprocess.run(["codesign", "--force", "--sign", "-", str(native_app / "Contents/Helpers/Worker")], check=True, capture_output=True)
    subprocess.run(["codesign", "--force", "--sign", "-", str(native_app)], check=True, capture_output=True)
    smoke.validate_macos_signature(native_app, "com.example.preview")
    (native_app / "Contents/Resources/settings.json").write_text('{"preview":false}\n')
    with pytest.raises(ValueError, match="signature"):
        smoke.validate_macos_signature(native_app, "com.example.preview")


@pytest.mark.platforms("macos")
def test_macos_admission_rejects_unsealed_app_and_wrong_signing_identifier(native_app):
    with pytest.raises(ValueError, match="signature"):
        smoke.validate_macos_signature(native_app, "com.example.preview")
    subprocess.run(["codesign", "--force", "--sign", "-", str(native_app / "Contents/Helpers/Worker")], check=True, capture_output=True)
    subprocess.run(["codesign", "--force", "--sign", "-", "--identifier", "com.example.other", str(native_app)], check=True, capture_output=True)
    with pytest.raises(ValueError, match="identity"):
        smoke.validate_macos_signature(native_app, "com.example.preview")
