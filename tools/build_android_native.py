#!/usr/bin/env python3
"""Build the pinned HEV packet engine. Native source and build products stay outside Git."""
import os,subprocess,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
COMMIT='74a76b9eca60f34b72f333f8664d353a0c9adf20'
def run(*args,**kw): return subprocess.run(list(map(str,args)),check=True,**kw)
def main():
    cache=Path(os.environ.get('COMPANY_BUILD_CACHE',ROOT/'build/android-native'));cache.mkdir(parents=True,exist_ok=True)
    source=cache/'hev-socks5-tunnel'
    if not (source/'.git').exists():run('git','clone','https://github.com/heiher/hev-socks5-tunnel.git',source)
    run('git','fetch','origin',COMMIT,cwd=source);run('git','checkout','--detach',COMMIT,cwd=source)
    run('git','submodule','update','--init','--recursive',cwd=source)
    ndk=Path(os.environ.get('ANDROID_NDK_HOME') or str(Path(os.environ['ANDROID_HOME'])/'ndk/27.2.12479018'))
    run(ndk/'ndk-build','-j4',f'NDK_PROJECT_PATH={source}',f'APP_BUILD_SCRIPT={source}/Android.mk',f'NDK_APPLICATION_MK={source}/Application.mk',
        'APP_ABI=arm64-v8a armeabi-v7a x86_64','APP_PLATFORM=android-29','APP_MODULES=hev-socks5-tunnel',
        f'NDK_OUT={cache}/obj',f'NDK_LIBS_OUT={ROOT}/android/app/src/main/jniLibs')
    notices=['Company Connect Android third-party notices\n\nNative engine: https://github.com/heiher/hev-socks5-tunnel\nPinned revision: '+COMMIT+'\n']
    for component in [source,source/'src/core',source/'third-part/hev-task-system',source/'third-part/lwip',source/'third-part/yaml']:
        files=[p for p in component.iterdir() if p.is_file() and p.name.lower().startswith(('license','copying'))]
        for path in files:notices.extend(['\n=== '+str(component.relative_to(source) or 'HEV')+' / '+path.name+' ===\n',path.read_text(errors='replace')])
    import urllib.request
    for name,url in [('JSch','https://raw.githubusercontent.com/mwiede/jsch/jsch-2.28.9/LICENSE.txt'),('Bouncy Castle','https://raw.githubusercontent.com/bcgit/bc-java/main/LICENSE.html')]:
        with urllib.request.urlopen(url) as response:notices.extend(['\n=== '+name+' ===\n',response.read().decode()])
    assets=ROOT/'android/app/src/main/assets';assets.mkdir(exist_ok=True,parents=True)
    (assets/'THIRD_PARTY_NOTICES.txt').write_text('\n'.join(notices))
if __name__=='__main__':main()
