"""Fixed public RSA teaching challenge. Plaintext is intentionally omitted."""
N = 100440259
E = 3
A = 5
B = 11
C1 = 78274439
C2 = 60373580
TASK = 'rsa-recovery'
PUBLIC = {'N':N, 'e':E, 'c1':C1, 'c2':C2, 'task_id':TASK,
          'message_encoding':'The service applies m2=a*m1+b before textbook RSA.',
          'candidate_relations':[{'a':3,'b':5},{'a':A,'b':B}]}
def check(m, a=A, b=B):
    return isinstance(m,int) and 0 <= m < N and pow(m,E,N)==C1 and pow(a*m+b,E,N)==C2
