package io.github.companyvpn;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.LinkedHashMap;
import java.util.Map;

/** Stored only inside the device-encrypted ProfileStore. */
final class ProfileBook {
    private final Map<String, Profile> profiles = new LinkedHashMap<>();
    private String selected;

    ProfileBook() { create("Default"); }

    String currentName() { return selected; }
    Profile current() { return profiles.get(selected); }
    String[] names() { return profiles.keySet().toArray(new String[0]); }
    void update(Profile profile) { profiles.put(selected, profile); }

    void select(String name) {
        if (!profiles.containsKey(name)) throw new IllegalArgumentException("Profile not found.");
        selected = name;
    }

    private String checked(String name, boolean renaming) {
        String value = name.trim();
        if (value.isEmpty() || value.length() > 60 || value.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Enter a profile name of 1 to 60 characters.");
        for (String existing : profiles.keySet()) {
            if (renaming && existing.equals(selected)) continue;
            if (value.equalsIgnoreCase(existing))
                throw new IllegalArgumentException("That profile name is already in use.");
        }
        return value;
    }

    void create(String name) {
        selected = checked(name, false);
        profiles.put(selected, new Profile());
    }

    void rename(String name) {
        String value = checked(name, true);
        Map<String, Profile> renamed = new LinkedHashMap<>();
        for (Map.Entry<String, Profile> entry : profiles.entrySet())
            renamed.put(entry.getKey().equals(selected) ? value : entry.getKey(), entry.getValue());
        profiles.clear();
        profiles.putAll(renamed);
        selected = value;
    }

    void deleteSelected() {
        profiles.remove(selected);
        if (profiles.isEmpty()) create("Default");
        else selected = profiles.keySet().iterator().next();
    }

    String encode() throws JSONException {
        JSONArray entries = new JSONArray();
        for (Map.Entry<String, Profile> entry : profiles.entrySet())
            entries.put(new JSONObject().put("name", entry.getKey())
                .put("route", new JSONObject(entry.getValue().encode())));
        return new JSONObject().put("version", 2).put("selected", selected)
            .put("profiles", entries).toString();
    }

    static ProfileBook decode(String text) throws JSONException {
        JSONObject root = new JSONObject(text);
        ProfileBook book = new ProfileBook();
        if (!root.has("profiles")) {
            book.update(Profile.decode(text));
            return book;
        }
        if (root.getInt("version") != 2) throw new JSONException("Unsupported profile format.");
        book.profiles.clear();
        JSONArray entries = root.getJSONArray("profiles");
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            book.create(entry.getString("name"));
            book.update(Profile.decode(entry.getJSONObject("route").toString()));
        }
        book.select(root.getString("selected"));
        return book;
    }
}
