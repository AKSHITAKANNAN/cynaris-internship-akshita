import numpy as np

# Broadcasting
a = np.array([10, 20, 30])
b = 5

print("Broadcasting:")
print(a + b)

# Vectorised Operations
x = np.array([1, 2, 3, 4])
y = np.array([5, 6, 7, 8])

print("Vectorised Addition:")
print(x + y)

print("Vectorised Multiplication:")
print(x * y)

# Matrix Multiplication
m1 = np.array([[1, 2], [3, 4]])
m2 = np.array([[5, 6], [7, 8]])

print("Matrix Multiplication:")
print(np.dot(m1, m2))
