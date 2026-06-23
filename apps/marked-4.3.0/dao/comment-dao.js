/*
 * In-memory comment DAO (NodeGoat-style): a class instantiated as a singleton, with async
 * methods like a real DB-backed DAO. It persists the raw markdown a user submits; findAll /
 * findById return it for rendering. Storage is marked-independent, so this file is identical
 * across the three CommonJS apps.
 */
class CommentDao {
  constructor() {
    this.comments = [{ id: 1, body: '# Welcome\nThe **first** comment.' }]; // benign seed
    this.nextId = 2;
  }

  async save(comment) {
    const record = { id: this.nextId++, body: String(comment.body ?? '') };
    this.comments.push(record); // persist raw, unsanitized markdown
    return record;
  }

  async findAll() {
    return this.comments.slice();
  }

  async findById(id) {
    return this.comments.find((c) => String(c.id) === String(id)) || null;
  }
}

module.exports = new CommentDao();
