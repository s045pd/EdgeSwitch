#!/usr/bin/env python3
"""Offline distribution inspection: ZIP/sha/PE/resources only, never runs code."""
import hashlib,json,struct,sys,zipfile,xml.etree.ElementTree as ET
from pathlib import Path

def pe_info(data):
    pe=struct.unpack_from('<I',data,0x3c)[0]
    if data[pe:pe+4] != b'PE\0\0': raise ValueError('Missing PE signature')
    machine,sections=struct.unpack_from('<HH',data,pe+4)
    opt_size=struct.unpack_from('<H',data,pe+20)[0];opt=pe+24
    magic=struct.unpack_from('<H',data,opt)[0]
    if magic!=0x20b:raise ValueError('Expected PE32+ AMD64 apphost')
    directory=opt+112
    sec=[]
    for i in range(sections):
        s=opt+opt_size+i*40
        size,va,rawsize,raw=struct.unpack_from('<IIII',data,s+8);sec.append((va,max(size,rawsize),raw))
    def offset(rva):
        for va,size,raw in sec:
            if va<=rva<va+size:return raw+rva-va
        raise ValueError('RVA outside sections')
    rsrc,size=struct.unpack_from('<II',data,directory+16);base=offset(rsrc)
    def entries(relative):
        p=base+relative;a,b=struct.unpack_from('<HH',data,p+12)
        return [struct.unpack_from('<II',data,p+16+i*8) for i in range(a+b)]
    roots=dict(entries(0))
    node=roots[24]
    while node&0x80000000: node=entries(node&0x7fffffff)[0][1]
    rva,length=struct.unpack_from('<II',data,base+node)
    manifest=data[offset(rva):offset(rva)+length].decode('utf-8-sig').rstrip('\0')
    root=ET.fromstring(manifest)
    level=root.find('.//{urn:schemas-microsoft-com:asm.v3}requestedExecutionLevel').attrib['level']
    cert_offset,cert_size=struct.unpack_from('<II',data,directory+32)
    return {'machine':hex(machine),'pe32Plus':True,'executionLevel':level,'authenticodeDirectoryBytes':cert_size,'hasIconGroup':14 in roots,'perMonitorV2':'PerMonitorV2' in manifest,'manifest':manifest}

def inspect(path):
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None,'ZIP CRC failure'
        names=z.namelist();assert len(names)==len(set(names)), 'Duplicate ZIP member'
        assert not any('\\' in n for n in names),'ZIP entries must use portable forward slashes'
        assert not any(n.startswith(('/', '\\')) or '..' in Path(n).parts for n in names),'Unsafe ZIP path'
        main=next(n for n in names if n.endswith('/EdgeSwitch.exe'))
        prefix=main[:-len('EdgeSwitch.exe')]
        writer=prefix+'Writer/EdgeSwitch.Writer.exe'
        assert prefix+'Licenses/WindowsDesktop-LICENSE.txt' in names, 'Missing Windows Desktop license'
        for candidate,level in [(main,'asInvoker'),(writer,'requireAdministrator')]:
            p=pe_info(z.read(candidate))
            assert p['machine']=='0x8664' and p['executionLevel']==level and p['hasIconGroup']
            assert p['authenticodeDirectoryBytes']==0, 'Unexpected signing state'
        for base,name,desktop in [(prefix,'EdgeSwitch',True),(prefix+'Writer/','EdgeSwitch.Writer',False)]:
            config=json.loads(z.read(base+name+'.runtimeconfig.json'))['runtimeOptions']
            frameworks={f['name']:f['version'] for f in config['includedFrameworks']}
            assert frameworks['Microsoft.NETCore.App']=='10.0.12'
            if desktop:assert frameworks['Microsoft.WindowsDesktop.App']=='10.0.12'
            for required in ['coreclr.dll','hostfxr.dll','hostpolicy.dll','System.Private.CoreLib.dll','LICENSE.txt','THIRD-PARTY-NOTICES.txt']:
                assert base+required in names,base+required
        manifest=z.read(prefix+'FILES.sha256').decode('utf-8-sig')
        verified=[]
        for line in manifest.splitlines():
            digest,name=line.split('  ',1)
            assert hashlib.sha256(z.read(prefix+name)).hexdigest()==digest,name
            verified.append(prefix+name)
        expected={n for n in names if not n.endswith('/') and n!=prefix+'FILES.sha256'}
        assert set(verified)==expected,'File manifest coverage mismatch'
        return {'zip':str(path.resolve()),'zipSHA256':hashlib.sha256(path.read_bytes()).hexdigest(),'zipBytes':path.stat().st_size,'zipCRC':'passed','fileHashesVerified':len(verified),'manifestCoversAllPayloadFiles':True,'uncompressedBytes':sum(i.file_size for i in z.infolist()),'main':pe_info(z.read(main)),'writer':pe_info(z.read(writer)),'runtime':'10.0.12 self-contained win-x64','functionalTestsExecuted':False,'nativeUIInteractionTested':False,'UACOrHostsMutationExecuted':False}

if __name__=='__main__':
    result=inspect(Path(sys.argv[1]));output=json.dumps(result,ensure_ascii=False,indent=2)+'\n'
    if len(sys.argv)>2:Path(sys.argv[2]).write_text(output)
    print(output)
