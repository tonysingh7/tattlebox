import pcbnew as k
F="/usr/share/kicad/footprints/"; mm=lambda x,y:k.VECTOR2I(k.FromMM(x),k.FromMM(y))
b=k.NewBoard("led.kicad_pcb"); nets={}
for n in("VIN","LED_A","GND"): nets[n]=k.NETINFO_ITEM(b,n); b.Add(nets[n])
def put(lib,fp,ref,val,x,y,pads):
    f=k.FootprintLoad(F+lib+".pretty",fp); f.SetReference(ref); f.SetValue(val); b.Add(f); f.SetPosition(mm(x,y))
    for p,n in pads.items(): f.FindPadByNumber(p).SetNet(nets[n])
    return f
j=put("Connector_PinHeader_2.54mm","PinHeader_1x02_P2.54mm_Vertical","J1","5V",104,105,{"1":"VIN","2":"GND"})
r=put("Resistor_SMD","R_0805_2012Metric","R1","1k",111,105,{"1":"VIN","2":"LED_A"})
d=put("LED_SMD","LED_0805_2012Metric","D1","RED",118,105,{"2":"LED_A","1":"GND"}); d.SetOrientationDegrees(180)
def track(pts,n):
    for a,c in zip(pts,pts[1:]):
        t=k.PCB_TRACK(b); t.SetStart(a); t.SetEnd(c); t.SetWidth(k.FromMM(.4)); t.SetLayer(k.F_Cu); t.SetNet(nets[n]); b.Add(t)
P=lambda f,n:f.FindPadByNumber(n).GetPosition()
track([P(j,"1"),P(r,"1")],"VIN"); track([P(r,"2"),P(d,"2")],"LED_A")
g,h=P(d,"1"),P(j,"2"); track([g,k.VECTOR2I(g.x,k.FromMM(109)),k.VECTOR2I(h.x+(k.FromMM(109)-h.y),k.FromMM(109)),h],"GND")
c=[mm(100,100),mm(123,100),mm(123,112),mm(100,112)]
for a,e in zip(c,c[1:]+c[:1]):
    s=k.PCB_SHAPE(b,k.SHAPE_T_SEGMENT); s.SetStart(a); s.SetEnd(e); s.SetLayer(k.Edge_Cuts); s.SetWidth(k.FromMM(.1)); b.Add(s)
k.SaveBoard("led.kicad_pcb",b)
