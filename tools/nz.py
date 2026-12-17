import sys
d=open(sys.argv[1],'rb').read()
s,e=int(sys.argv[2],16),int(sys.argv[3],16)
i=s; runs=[]
while i<e:
    if d[i]:
        j=i
        while j<e and any(d[j:j+32]): j+=32
        runs.append((i,j)); i=j
    else: i+=1
for a,b in runs: print(hex(a),hex(b),b-a)
