SELECT AtomicNumber AS atomic_number, Symbol AS symbol, Name AS name, AtomicWeight AS atomic_weight, ElectronConfiguration AS configuration,
       Electronegativity AS electronegativity, AtomicRadius AS radius, IonizationEnergy AS ionization_energy, ElectronAffinity AS electron_affinity,
       StandardState AS state, MeltingPoint AS melting_point, BoilingPoint AS boiling_point, Density AS density, GroupBlock AS kind, YearDiscovered AS discovered
FROM raw
