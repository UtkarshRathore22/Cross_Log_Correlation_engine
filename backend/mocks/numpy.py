import math

float32 = float
_max = max

class MockArray(list):
    def sum(self):
        return sum(self)
    def __truediv__(self, other):
        return MockArray([x / other for x in self])
    def __rtruediv__(self, other):
        return MockArray([other / x for x in self])
    def __mul__(self, other):
        return MockArray([x * other for x in self])
    def __rmul__(self, other):
        return MockArray([other * x for x in self])
    def __add__(self, other):
        if isinstance(other, list):
            return MockArray([x + y for x, y in zip(self, other)])
        return MockArray([x + other for x in self])
    def __radd__(self, other):
        return self.__add__(other)
    def __sub__(self, other):
        if isinstance(other, list):
            return MockArray([x - y for x, y in zip(self, other)])
        return MockArray([x - other for x in self])
    def __rsub__(self, other):
        if isinstance(other, list):
            return MockArray([y - x for x, y in zip(self, other)])
        return MockArray([other - x for x in self])
    def reshape(self, *args):
        return self
    def tolist(self):
        return list(self)
    def astype(self, dtype):
        return self

class MockRandom:
    def rand(self, *args):
        import random as r
        size = args[0] if args else 1
        return MockArray([r.random() for _ in range(size)])

random = MockRandom()

def array(val, dtype=None):
    if isinstance(val, (list, tuple)):
        return MockArray(val)
    return val

def mean(val):
    return sum(val)/len(val) if val else 0

def max(val):
    if isinstance(val, (list, tuple)):
        return _max(val) if val else 0
    return val

def std(val):
    if not val or len(val) <= 1:
        return 0
    m = sum(val)/len(val)
    return math.sqrt(sum((x-m)**2 for x in val)/(len(val)-1))

def zeros(size):
    return MockArray([0.0] * size)

def argmax(val):
    lst = list(val)
    return lst.index(_max(lst))
