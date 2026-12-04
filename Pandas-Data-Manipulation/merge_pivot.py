import pandas as pd

data = pd.read_csv("data/indian_population.csv")

# Select total population records
population = data[data["Age"] == "All ages"].copy()

# Create a small reference dataset
state_info = pd.DataFrame({
    "State": [33, 28, 10],
    "Region": ["South", "South", "East"]
})

# Merge two datasets using State column
merged = pd.merge(population, state_info, on="State", how="inner")

print("Merged Data:")
print(merged[["Area Name", "Total Persons", "Region"]])

# Pivot Table: Compare male and female population by state
pivot = pd.pivot_table(
    population,
    values=["Total Males", "Total Females"],
    index="Area Name",
    aggfunc="sum"
)

print("\nPivot Table:")
print(pivot.head(10))
