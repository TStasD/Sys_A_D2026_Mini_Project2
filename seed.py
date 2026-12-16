import random
from datetime import datetime, timedelta
import mysql.connector
from werkzeug.security import generate_password_hash

# Database connection settings — change password to match your local MySQL setup
DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "TSTASDTSTASD1205",
    "database": "media_tracker",
}


def main():
    # Connect to MySQL and create a cursor to run SQL commands
    conn = mysql.connector.connect(**DB_CONFIG)
    cursor = conn.cursor()

    try:
        # Clear existing data so you can re-run seed.py safely during testing
        cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
        for table in ("activity_log", "comments", "user_media", "media", "users"):
            cursor.execute(f"TRUNCATE TABLE {table}")
        cursor.execute("SET FOREIGN_KEY_CHECKS = 1")

        # ---------------------------------------------------------
        # 1. INSERT 8 USERS (1 admin + 7 regular users)
        # ---------------------------------------------------------
        # Passwords are hashed at runtime—never stored as plain text or hardcoded hashes
        users_spec = [
            ("admin_alex", "alex@mediatracker.local", "admin123", "admin"),
            ("maya_chen", "maya@mediatracker.local", "password123", "user"),
            ("liam_patel", "liam@mediatracker.local", "password123", "user"),
            ("sofia_garcia", "sofia@mediatracker.local", "password123", "user"),
            ("noah_kim", "noah@mediatracker.local", "password123", "user"),
            ("emma_wright", "emma@mediatracker.local", "password123", "user"),
            ("tariq_ali", "tariq@mediatracker.local", "password123", "user"),
            ("hana_sato", "hana@mediatracker.local", "password123", "user"),
        ]

        now = datetime.now()
        user_rows = []
        for idx, (username, email, raw_pw, role) in enumerate(users_spec):
            pw_hash = generate_password_hash(raw_pw)
            created_at = now - timedelta(days=30 - idx * 2)
            last_login = now - timedelta(hours=idx * 5)
            user_rows.append((username, email, pw_hash, role, created_at, last_login))

        cursor.executemany(
            """
            INSERT INTO users (username, email, password_hash, role, created_at, last_login)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            user_rows,
        )

        # Fetch actual user IDs from the database
        cursor.execute("SELECT id, username FROM users ORDER BY id")
        users = cursor.fetchall()  # [(1, 'admin_alex'), ...]
        user_ids = [u[0] for u in users]

        # ---------------------------------------------------------
        # 2. INSERT 25 MEDIA ITEMS (5 of each type)
        # ---------------------------------------------------------
        media_rows = [
            # Movies (5) - total_units = 1
            ("Inception", "movie", "Sci-Fi", 2010, 1, "A thief enters dreams to plant an idea."),
            ("Spirited Away", "movie", "Fantasy", 2001, 1, "A girl navigates a mysterious spirit world."),
            ("Parasite", "movie", "Thriller", 2019, 1, "Two families become entangled in Seoul."),
            ("The Dark Knight", "movie", "Action", 2008, 1, "Batman faces the Joker in Gotham."),
            ("Interstellar", "movie", "Sci-Fi", 2014, 1, "Astronauts search for a new habitable planet."),

            # Shows (5) - total_units = episodes
            ("Breaking Bad", "show", "Crime Drama", 2008, 62, "A chemistry teacher turns to making meth."),
            ("Severance", "show", "Sci-Fi Thriller", 2022, 19, "Employees separate work and personal memories."),
            ("The Bear", "show", "Drama", 2022, 28, "A fine-dining chef runs his family sandwich shop."),
            ("Dark", "show", "Mystery", 2017, 26, "A small town uncovers a time-travel conspiracy."),
            ("Arcane", "show", "Animation", 2021, 18, "Two sisters fight on opposite sides in Piltover."),

            # Books (5) - total_units = pages
            ("Dune", "book", "Sci-Fi", 1965, 688, "Politics and survival on the desert planet Arrakis."),
            ("The Hobbit", "book", "Fantasy", 1937, 310, "Bilbo Baggins joins a quest to reclaim Erebor."),
            ("Project Hail Mary", "book", "Sci-Fi", 2021, 496, "A lone astronaut must save Earth from disaster."),
            ("1984", "book", "Dystopian", 1949, 328, "Life under total surveillance in Oceania."),
            ("Atomic Habits", "book", "Non-Fiction", 2018, 320, "Practical strategies for building small habits."),

            # Manga / Manhwa (5) - total_units = chapters
            ("Solo Leveling", "manga", "Action Fantasy", 2018, 200, "A weak hunter gains a system to level up."),
            ("Berserk", "manga", "Dark Fantasy", 1989, 376, "Guts battles demons in a brutal medieval world."),
            ("Omniscient Reader", "manga", "Fantasy", 2020, 230, "A reader's favorite web novel becomes reality."),
            ("Chainsaw Man", "manga", "Action", 2018, 185, "A boy merges with a chainsaw devil to survive."),
            ("Vagabond", "manga", "Historical", 1998, 327, "The fictionalized life of swordsman Musashi."),

            # Anime (5) - total_units = episodes
            ("Fullmetal Alchemist: Brotherhood", "anime", "Adventure", 2009, 64, "Two brothers seek the Philosopher's Stone."),
            ("Frieren: Beyond Journey's End", "anime", "Fantasy", 2023, 28, "An elf mage reflects on life after defeating the Demon King."),
            ("Attack on Titan", "anime", "Action", 2013, 94, "Humanity fights for survival behind giant walls."),
            ("Steins;Gate", "anime", "Sci-Fi", 2011, 24, "Friends accidentally invent a way to send texts to the past."),
            ("Mob Psycho 100", "anime", "Comedy Action", 2016, 37, "A powerful psychic teen tries to live a normal life."),
        ]

        cursor.executemany(
            """
            INSERT INTO media (title, type, genre, year, total_units, description)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            media_rows,
        )

        cursor.execute("SELECT id, title, total_units FROM media ORDER BY id")
        media_list = cursor.fetchall()  # [(1, 'Inception', 1), ...]

        # ---------------------------------------------------------
        # 3. INSERT 60 USER_MEDIA ROWS (unique user_id + media_id pairs)
        # ---------------------------------------------------------
        random.seed(42)  # Fixed seed so sample data is repeatable

        # Build all possible (user, media) pairs and pick 60 unique ones
        all_pairs = [(uid, m) for uid in user_ids for m in media_list]
        chosen_pairs = random.sample(all_pairs, 60)

        statuses = ["watching", "completed", "on_hold", "dropped", "plan_to_watch"]
        user_media_rows = []

        for uid, (mid, _title, total_units) in chosen_pairs:
            status = random.choice(statuses)

            if status == "completed":
                progress = total_units
                score = random.randint(6, 10)
            elif status == "plan_to_watch":
                progress = 0
                score = None  # Not rated yet
            elif status == "watching":
                progress = random.randint(0, max(0, total_units - 1))
                score = random.choice([None, random.randint(6, 10)])
            elif status == "on_hold":
                progress = random.randint(1, max(1, total_units - 1)) if total_units > 1 else 0
                score = random.choice([None, random.randint(5, 8)])
            else:  # dropped
                progress = random.randint(0, max(1, total_units // 2))
                score = random.randint(1, 5)

            updated_at = now - timedelta(days=random.randint(0, 20), hours=random.randint(0, 23))
            user_media_rows.append((uid, mid, status, progress, score, updated_at))

        cursor.executemany(
            """
            INSERT INTO user_media (user_id, media_id, status, progress, score, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            user_media_rows,
        )

        # ---------------------------------------------------------
        # 4. INSERT 20 COMMENTS
        # ---------------------------------------------------------
        sample_comments = [
            "The pacing in the second half was incredible.",
            "A bit slow at the start, but totally worth sticking with.",
            "Easily one of my favorites in this genre.",
            "The soundtrack alone makes this unforgettable.",
            "Great characters, though the ending felt slightly rushed.",
            "Rewatching/rereading this for the third time and still catching new details.",
            "Strong world-building and really sharp dialogue.",
            "Not usually my kind of story, but this surprised me.",
            "Put it on hold for exams, can't wait to finish it.",
            "Visuals and art direction are top-tier.",
        ]

        comment_rows = []
        for i in range(20):
            uid = random.choice(user_ids)
            mid = random.choice(media_list)[0]
            text = sample_comments[i % len(sample_comments)]
            created_at = now - timedelta(days=random.randint(0, 15), hours=random.randint(0, 23))
            comment_rows.append((uid, mid, text, created_at))

        cursor.executemany(
            """
            INSERT INTO comments (user_id, media_id, text, created_at)
            VALUES (%s, %s, %s, %s)
            """,
            comment_rows,
        )

        # ---------------------------------------------------------
        # 5. INSERT 30 ACTIVITY_LOG ROWS
        # ---------------------------------------------------------
        actions = [
            ("LOGIN", "User signed in"),
            ("ADDED_MEDIA", "Added a title to tracking list"),
            ("UPDATED_PROGRESS", "Updated progress counter"),
            ("RATED_MEDIA", "Submitted a 1-10 score"),
            ("POSTED_COMMENT", "Posted a new comment on a media page"),
        ]

        activity_rows = []
        for i in range(30):
            uid = random.choice(user_ids)
            action, base_detail = actions[i % len(actions)]
            title = random.choice(media_list)[1]
            details = base_detail if action == "LOGIN" else f"{base_detail}: {title}"
            created_at = now - timedelta(days=random.randint(0, 14), minutes=random.randint(0, 1400))
            activity_rows.append((uid, action, details, created_at))

        cursor.executemany(
            """
            INSERT INTO activity_log (user_id, action, details, created_at)
            VALUES (%s, %s, %s, %s)
            """,
            activity_rows,
        )

        # Save all inserts permanently
        conn.commit()
        print("Seeded successfully: 8 users, 25 media, 60 user_media, 20 comments, 30 activity_log rows.")

    except mysql.connector.Error as err:
        conn.rollback()
        print(f"Database error: {err}")
    finally:
        cursor.close()
        conn.close()


if __name__ == "__main__":
    main()