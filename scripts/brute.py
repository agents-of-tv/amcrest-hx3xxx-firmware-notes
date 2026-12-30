from unicorn import *
from unicorn.arm_const import *
import time
pl=open('uboot_payload.bin','rb').read()
BASE=0x12000000; SIZE=0x40000
STACK=0x13000000; STACKSZ=0x100000
SENT=0x14F00000

def dec(data, flags, direction=1, chunk=0x200):
    mu=Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(BASE,SIZE); mu.mem_write(BASE,pl)
    mu.mem_map(STACK,STACKSZ)
    mu.mem_map(0x20000000,(len(data)+0xfff)&~0xfff); mu.mem_write(0x20000000,data)
    mu.mem_map(SENT,0x1000)
    mu.reg_write(UC_ARM_REG_SP,STACK+STACKSZ-0x1000)
    mu.reg_write(UC_ARM_REG_LR,SENT)
    mu.reg_write(UC_ARM_REG_R0,0x20000000); mu.reg_write(UC_ARM_REG_R1,0x20000000); mu.reg_write(UC_ARM_REG_R2,chunk)
    hit=[0]
    def hc(mu,a,s,u):
        if a==0x12022f44:
            sp=mu.reg_read(UC_ARM_REG_SP)
            mu.mem_write(sp, bytes([flags,0,0,0]))
            mu.mem_write(sp+4, direction.to_bytes(4,'little'))
    mu.hook_add(UC_HOOK_CODE,hc)
    try:
        mu.emu_start(0x1201eeb4, SENT, count=200000000)
        return bytes(mu.mem_read(0x20000000,len(data))), None
    except UcError as e:
        return None, (str(e), hex(mu.reg_read(UC_ARM_REG_PC)))

d=open('romfs-x.squashfs.img','rb').read()
for srcname, buf in (('whole', d[:0x2000]), ('body', d[64:64+0x2000])):
    for flags in (0x00,0x01,0x10,0x11,0x20,0x21):
        out,err=dec(buf, flags, 1)
        if out is None: print(srcname, hex(flags), 'ERR', err); continue
        print(srcname, hex(flags), out[:16].hex(), 'hsqs@', out.find(b'hsqs'))
