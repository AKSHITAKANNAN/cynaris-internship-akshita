import pandas as pd

data = pd.read_csv("data/indian_population.csv")

# Filtering: Select only Tamil Nadu records
tamil_nadu = data[data["Area Name"].str.contains("TAMIL NADU", case=False, na=False)]

print("Tamil Nadu Data:")
print(tamil_nadu.head())

# GroupBy: Calculate total population by area
population = data[data["Age"] == "All ages"]

grouped = population.groupby("Area Name")["Total Persons"].sum()

print("\nPopulation by Area:")
print(grouped.head(15))
