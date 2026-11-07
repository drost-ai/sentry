"""Bounded reference for inline staging/publication outcome refinement."""
import itertools,json,copy

# Records are (owned sequence, claimed digest, supplied digest, canonical tag,
# metadata in scope). One part per record suffices to expose ownership/order.
options=list(itertools.product((0,1),('x','y'),('x','y','invalid'),('a','b'),(False,True)))
initials=[({},{}),({0:'x'},{}),({0:'y'},{}),({},{0:('x','a')}),({},{0:('y','b')})]

def execute(batch,initial,epoch,broken=None):
    staged,records=copy.deepcopy(initial)
    starting=staged.copy();errors={}
    def existing(r,rows):
        seq,sha,data,tag,scope=r
        if not epoch:return False,'epoch'
        if seq in rows:return (True,None) if rows[seq]==sha else (False,'identity')
        if seq in records:return (True,None) if records[seq][0]==sha else (False,'identity')
        return False,None
    checks=[existing(r,starting) for r in batch]
    for i,r in enumerate(batch):
        seq,sha,data,tag,scope=r
        done,err=existing(r,staged) if broken=='sequential-check' else checks[i]
        if not err and not done:
            if data!=sha:err='digest'
            elif seq in staged:
                if staged[seq]!=sha:err='identity'
            elif seq in records:err='identity'
            else:staged[seq]=sha
        if err:errors[i]=err
    if broken=='identity-errors':
        errors={i:errors[j] for i,r in enumerate(batch) for j,q in enumerate(batch) if r[0]==q[0] and j in errors}
    return publish(batch,staged,records,errors,epoch)

def publish(batch,staged,records,errors,epoch):
    outcomes=[]
    for i,(seq,sha,data,tag,scope) in enumerate(batch):
        if i in errors:outcomes.append(('rejected',errors[i]));continue
        if not scope:outcomes.append(('rejected','scope'));continue
        if not epoch:outcomes.append(('rejected','epoch'));continue
        if seq in records:
            outcomes.append(('duplicate',None) if records[seq]==(sha,tag) else ('rejected','identity'));continue
        if staged.get(seq)!=sha:outcomes.append(('rejected','unstaged'));continue
        records[seq]=(sha,tag);del staged[seq];outcomes.append(('committed',None))
    return outcomes,staged,records

def separate_staging_reference(batch,initial,epoch):
    # Old route: read starting state, hash all unknown bodies before the writer,
    # stage only the successful prepared work, then publish valid records.
    staged,records=copy.deepcopy(initial)
    errors={};todo=[]
    for i,(seq,sha,data,tag,scope) in enumerate(batch):
        if not epoch:errors[i]='epoch'
        elif seq in staged:
            if staged[seq]!=sha:errors[i]='identity'
        elif seq in records:
            if records[seq][0]!=sha:errors[i]='identity'
        elif data!=sha:errors[i]='digest'
        else:todo.append(i)
    for i in todo:
        seq,sha,_,_,_=batch[i]
        if seq in staged:
            if staged[seq]!=sha:errors[i]='identity'
        elif seq in records:errors[i]='identity'
        else:staged[seq]=sha
    # Publication is a shared contract assumption: the production commitRecord
    # implementation is unchanged; this reference checks staging refinement.
    return publish(batch,staged,records,errors,epoch)

count=0;controls={}
for batch in itertools.product(options,repeat=2):
    for initial in initials:
        for epoch in (False,True):
            reference=separate_staging_reference(batch,initial,epoch)
            actual=execute(batch,initial,epoch)
            assert reference==actual,(batch,initial,epoch,reference,actual)
            count+=1
            for broken in ('sequential-check','identity-errors'):
                if broken not in controls:
                    bad=execute(batch,initial,epoch,broken=broken)
                    if reference!=bad:controls[broken]={'detected':True,'batch':batch,'initial':initial,'epoch':epoch,'reference':reference,'broken':bad}
assert len(controls)==2
print(json.dumps({'cases':count,'correct_passed':True,'negative_controls':controls,'scope':'finite staging-refinement reference with independent old-route preparation, one part/two records/two owned sequences; publication is a shared contract assumption; no GoSQL/cryptographic/temporal/deadline proof'},indent=2))
