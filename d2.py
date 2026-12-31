import time, kas_lib as K
ADDR='kaspa:qqc2pl0h0h0dekeqn7qz65spn7pfnsswalzugnuk4nvwnwdjfftpwfp75z3lm'
t=time.time(); p=K.pairs_for(ADDR)
print('pairs', len(p), 'secs', round(time.time()-t,1))
for e,s,r,pub in p[:6]:
    print('e', hex(e)[:14], 's', hex(s)[:14], 'r', hex(r)[:14], 'pub', pub[:20])
