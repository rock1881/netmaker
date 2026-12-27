"""Patch the reviewed v1.8.5 device-policy forms, preserving managed/user policies."""
import hashlib
from pathlib import Path
import sys

EXPECTED = {
    'DeleteACLModal-2daT5Le7.js':'a702dbb2a4283f8978ce6572c42b376e79fc47c9eddaa2c5b681c03376b957dd',
    'DeleteACLModal-L1reimxx.js':'d0799806fc349e876358dc0a3c0ee1892a7cdf8f8d0af0de162be44910bb112a',
}

def patch(data):
    text=data.decode()
    def replace(old,new):
        nonlocal text
        if text.count(old)!=1:
            raise ValueError('Unexpected device-policy form: '+old[:50])
        text=text.replace(old,new)
    replace(',Y(1))},[T,Ms,ts,E?.service])',')},[T,Ms,ts,E?.service])')
    replace(',e.useEffect(()=>{T||Y(1)},[T])','')
    replace('e.useEffect(()=>{_e||A(1)},[_e]);','')
    for ee,state,setter,flag,guard in [
        ('T','Z','Y','je','if(!T||ls)return;'),
        ('_e','R','A','O','if(!_e)return void A(1);'),
    ]:
        old=('s.jsx($,{title:'+ee+'?"":"Changing direction is only available on Pro",children:s.jsx("img",{onClick:()=>{'+guard+
             'const e=0==='+state+'?1:0;'+setter+'(e),'+flag+'(0===e)},src:Oe,className:`w-full scale-110 ${'+ee+
             '?"cursor-pointer":"cursor-not-allowed"} ${'+ee+'&&0==='+state+'?"opacity-30":""}`,alt:"Left arrow"})})')
        new=('s.jsxs("div",{className:"w-full flex flex-col gap-2",children:['
             's.jsx("img",{src:Oe,className:`w-full scale-110 ${0==='+state+'?"opacity-30":""}`,alt:"Left arrow"}),'
             's.jsxs("select",{"aria-label":"Traffic direction",value:'+state+',onChange:t=>{const e=Number(t.target.value);'+setter+'(e),'+flag+'(0===e)},'
             'className:"w-full rounded border border-stroke-default bg-bg-default px-1 py-2 text-xs text-text-primary",'
             'children:[s.jsx("option",{value:1,children:"Two-way"}),s.jsx("option",{value:0,children:"One-way: source to destination"})]})]})')
        replace(old,new)
    return text.encode()

if __name__=='__main__':
    source,out=map(Path,sys.argv[1:])
    out.mkdir(parents=True,exist_ok=True)
    for name,checksum in EXPECTED.items():
        raw=(source/name).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=checksum:
            raise ValueError('Unreviewed asset '+name)
        updated=patch(raw)
        (out/name).write_bytes(updated)
        print(name,hashlib.sha256(updated).hexdigest())
