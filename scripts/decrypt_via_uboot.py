from unicorn import *
from unicorn.arm_const import *
import time, sys
pl=open('uboot_payload.bin','rb').read()
BASE=0x12000000; SIZE=0x40000
STACK=0x13000000; STACKSZ=0x100000
SENT=0x14F00000
def decrypt(d, flags, base=0x20000000):
    mu=Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(BASE,SIZE); mu.mem_write(BASE,pl)
    mu.mem_map(STACK,STACKSZ)
    mu.mem_map(base,(len(d)+0xfff)&~0xfff); mu.mem_write(base,d)
    mu.mem_map(SENT,0x1000)
    mu.reg_write(UC_ARM_REG_SP,STACK+STACKSZ-0x1000)
    mu.reg_write(UC_ARM_REG_LR,SENT)
    mu.reg_write(UC_ARM_REG_R0,base); mu.reg_write(UC_ARM_REG_R1,base); mu.reg_write(UC_ARM_REG_R2,len(d))
    def hc(mu,a,s,u):
        if a==0x12022f70:      # ldrb fp,[sp,0x350] - frame already allocated
            sp=mu.reg_read(UC_ARM_REG_SP)
            mu.mem_write(sp+0x350, bytes([flags,0,0,0]))
    mu.hook_add(UC_HOOK_CODE,hc)
    mu.emu_start(0x1201eeb4, SENT, count=200000000000)
    return bytes(mu.mem_read(base,len(d)))
if __name__=='__main__':
    d=open('romfs-x.squashfs.img','rb').read()[:0x2000]
    for fl in (0x00,0x10):
        out=decrypt(d, fl)
        print(hex(fl), out[:16].hex(), 'hsqs@', out.find(b'hsqs'))
