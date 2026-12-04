import pandas as pd

# Load Indian Census dataset
data = pd.read_csv("data/indian_population.csv")

# Display first 10 rows
print("First 10 Rows:")
print(data.head(10))

# Display dataset shape
print("\nDataset Shape:")
print(data.shape)

# Display column data types
print("\nData Types:")
print(data.dtypes)
