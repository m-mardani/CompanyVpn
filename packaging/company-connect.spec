from pathlib import Path
import sys
from PyInstaller.utils.hooks import collect_submodules, copy_metadata
root = Path(SPECPATH).parent
hidden = collect_submodules('keyring.backends')
vpn = root/'build/vpn'
engine = 'hev-socks5-tunnel.exe' if sys.platform == 'win32' else 'hev-socks5-tunnel'
binaries = [(str(vpn/engine), '.')]
if sys.platform == 'win32':
    binaries.extend((str(vpn/name), '.') for name in ('wintun.dll', 'cc-filter.dll'))
assets = 'android/app/src/main/assets'
datas = [(str(root/'icon.svg'), '.'), (str(root/'chevron-down.svg'), '.'),
         (str(root/assets/'udp_relay.py'), assets),
         (str(vpn/'VPN-NOTICES.txt'), '.')]
for package in ('keyring','asyncssh','cryptography','PySide6','shiboken6'):
    datas += copy_metadata(package)
if sys.platform == 'linux':
    hidden += ['secretstorage','jeepney']
    datas += [(str(root/'wg_server.py'), '.')]
a = Analysis([str(root/'app.py')], pathex=[str(root)], binaries=binaries, datas=datas,
             hiddenimports=hidden, excludes=['gi','pytest'], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz,a.scripts,[],exclude_binaries=True,name='CompanyConnect',debug=False,
          strip=False,upx=False,console=False,
          icon=str(root/'build/app.ico') if sys.platform=='win32' else None)
coll = COLLECT(exe,a.binaries,a.datas,strip=False,upx=False,name='CompanyConnect')
if sys.platform == 'darwin':
    app = BUNDLE(coll,name='CompanyConnect.app',icon=str(root/'build/app.icns'),
                 bundle_identifier='io.github.companyvpn.CompanyConnect',
                 info_plist={'CFBundleShortVersionString':'0.4.0','CFBundleVersion':'0.4.0',
                             'NSHighResolutionCapable':True,'LSMinimumSystemVersion':'13.0'})
