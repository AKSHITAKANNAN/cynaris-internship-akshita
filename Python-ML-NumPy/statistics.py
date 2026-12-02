import numpy as np
import pandas as pd

# Read CSV dataset
data = pd.read_csv("data.csv")

# Select numerical columns
marks = data[["Maths", "Science", "English"]]

# Calculate mean
print("Mean:")
print(marks.mean())

# Calculate standard deviation
print("\nStandard Deviation:")
print(marks.std())

# Calculate correlation
print("\nCorrelation:")
print(marks.corr())
