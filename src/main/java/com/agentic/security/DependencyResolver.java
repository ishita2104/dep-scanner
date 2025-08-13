package com.agentic.security;

import org.apache.maven.model.Dependency;
import org.apache.maven.model.Model;
import org.apache.maven.model.io.xpp3.MavenXpp3Reader;

import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;

public class DependencyResolver {
    public static List<Dependency> resolveFromPom(String pomPath) throws Exception {
        MavenXpp3Reader reader = new MavenXpp3Reader();
        Model model = reader.read(new FileReader(pomPath));
        return model.getDependencies() != null ? model.getDependencies() : new ArrayList<>();
    }
}
