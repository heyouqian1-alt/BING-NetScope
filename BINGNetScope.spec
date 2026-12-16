from PyInstaller.utils.hooks import collect_data_files

a = Analysis(['main.py','desktop.py'], pathex=['.'],
    datas=collect_data_files('pycountry', includes=['databases/iso3166-1.json']),
    hiddenimports=['socksio','dns.rdtypes.ANY.TXT'],
    excludes=['tkinter','unittest.mock'], noarchive=False)
pyz=PYZ(a.pure)
def app(name,console,idx):
    return EXE(pyz,a.scripts[:-2]+[a.scripts[idx]],[],exclude_binaries=True,
               name=name,console=console,icon='ui/icon.ico',upx=False)
gui=app('BINGNetScope',False,-1)
cli=app('netscope-cli',True,-2)
COLLECT(gui,cli,a.binaries,a.datas,name='BINGNetScope',upx=False)
