#!/usr/bin/env python3
"""Build and smoke-check native desktop installers on their corresponding OS."""
import json,os,platform,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from version import VERSION

def run(*args,**kwargs):
    return subprocess.run(list(map(str,args)),check=True,cwd=ROOT,**kwargs)

def main():
    os.chdir(ROOT)
    build=ROOT/'build';build.mkdir(exist_ok=True)
    output=ROOT/'release-artifacts';output.mkdir(exist_ok=True)
    os.environ['QT_QPA_PLATFORM']='offscreen'
    from PySide6 import QtGui,QtWidgets
    from PIL import Image
    app=QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    QtGui.QIcon(str(ROOT/'icon.svg')).pixmap(1024,1024).save(str(build/'app.png'))
    with Image.open(build/'app.png') as image:
        image.save(build/'app.ico',format='ICO',sizes=[(16,16),(32,32),(48,48),(128,128),(256,256)])
        image.save(build/'app.icns',format='ICNS')
    run(sys.executable,'-m','PyInstaller','--noconfirm','--clean',ROOT/'packaging/company-connect.spec')
    if sys.platform=='darwin':exe=ROOT/'dist/CompanyConnect.app/Contents/MacOS/CompanyConnect'
    elif sys.platform=='win32':exe=ROOT/'dist/CompanyConnect/CompanyConnect.exe'
    else:exe=ROOT/'dist/CompanyConnect/CompanyConnect'
    report=build/'smoke-report.json'
    run(exe,'--smoke-test','--smoke-report',report,timeout=90,env=os.environ.copy())
    assert json.loads(report.read_text())['status']=='ok'
    if sys.platform=='linux':
        arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine()]
        stage=build/'deb';shutil.rmtree(stage,ignore_errors=True)
        (stage/'DEBIAN').mkdir(parents=True)
        shutil.copytree(ROOT/'dist/CompanyConnect',stage/'opt/company-connect')
        binary=stage/'usr/bin';binary.mkdir(parents=True)
        launcher=binary/'company-connect';launcher.write_text('#!/bin/sh\nexec /opt/company-connect/CompanyConnect "$@"\n');launcher.chmod(0o755)
        desktop=stage/'usr/share/applications';desktop.mkdir(parents=True)
        (desktop/'company-connect.desktop').write_text('[Desktop Entry]\nType=Application\nName=Company Connect\nExec=company-connect\nIcon=company-connect\nTerminal=false\nCategories=Network;\n')
        icons=stage/'usr/share/icons/hicolor/scalable/apps';icons.mkdir(parents=True)
        shutil.copy2(ROOT/'icon.svg',icons/'company-connect.svg')
        (stage/'DEBIAN/control').write_text(f'Package: company-connect\nVersion: {VERSION}\nArchitecture: {arch}\nMaintainer: CompanyVpn contributors\nDepends: libc6 (>= 2.35), libgl1, libegl1, libopengl0, libxkbcommon0\nSection: net\nPriority: optional\nHomepage: https://github.com/m-mardani/CompanyVpn\nDescription: Desktop SSH routes for company network access\n Includes the Python runtime and Qt desktop interface.\n')
        run('dpkg-deb','--root-owner-group','--build',stage,output/f'CompanyConnect-{VERSION}-ubuntu-{arch}.deb')
    elif sys.platform=='darwin':
        stage=build/'dmg';shutil.rmtree(stage,ignore_errors=True);stage.mkdir()
        shutil.copytree(ROOT/'dist/CompanyConnect.app',stage/'CompanyConnect.app',symlinks=True)
        (stage/'Applications').symlink_to('/Applications')
        run('codesign','--verify','--deep','--strict',stage/'CompanyConnect.app')
        arch='arm64' if platform.machine()=='arm64' else 'x64'
        run('hdiutil','create','-volname','Company Connect','-srcfolder',stage,'-ov','-format','UDZO',output/f'CompanyConnect-{VERSION}-macos-{arch}.dmg')
    else:
        os.environ['COMPANY_CONNECT_VERSION']=VERSION
        candidates=[shutil.which('ISCC.exe'),str(Path(os.environ.get('PROGRAMFILES(X86)','C:/Program Files (x86)'))/'Inno Setup 6/ISCC.exe')]
        compiler=next((x for x in candidates if x and Path(x).exists()),None)
        if not compiler:raise RuntimeError('Inno Setup compiler not found')
        run(compiler,ROOT/'packaging/windows.iss')
    print('Native installer build and offline GUI smoke check succeeded.')
if __name__=='__main__':main()
