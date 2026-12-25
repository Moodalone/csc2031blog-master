from flask import Blueprint, render_template, flash, url_for, redirect, request
from config import db, Post, security_logger
from posts.forms import PostForm
from sqlalchemy import desc
from flask_login import current_user, login_required
from config import role_required


posts_bp = Blueprint('posts', __name__, template_folder='templates')


@posts_bp.route('/posts')
@login_required
@role_required('end_user')
def posts():
    # Fetch posts created by the logged-in user
    user_posts = Post.query.filter_by(userid=current_user.id).order_by(desc('id')).all()
    return render_template('posts/posts.html', posts=user_posts)


@posts_bp.route('/create', methods=['GET', 'POST'])
@login_required
@role_required('end_user')
def create():
    form = PostForm()
    if form.validate_on_submit():
        new_post = Post(title=form.title.data, body=form.body.data, userid=current_user.id)
        db.session.add(new_post)
        db.session.commit()

        # Log post creation event
        security_logger.info(
            f"Post Created - Title: {new_post.title}, User: {current_user.email}, IP: {request.remote_addr}"
        )

        flash('Post created successfully.', category='success')
        return redirect(url_for('posts.posts'))
    return render_template('posts/create.html', form=form)



@posts_bp.route('/<int:id>/update', methods=['GET', 'POST'])
@login_required
@role_required('end_user')
def update(id):
    post_to_update = Post.query.filter_by(id=id).first()

    if not post_to_update or post_to_update.userid != current_user.id:
        flash('You are not authorized to update this post.', 'danger')
        return redirect(url_for('posts.posts'))

    form = PostForm()
    if form.validate_on_submit():
        old_title = post_to_update.title
        old_body = post_to_update.body

        post_to_update.update(title=form.title.data, body=form.body.data)

        # Log post update event
        security_logger.info(
            f"Post Updated - Old Title: {old_title}, New Title: {post_to_update.title}, "
            f"User: {current_user.email}, IP: {request.remote_addr}"
        )

        flash('Post updated successfully.', 'success')
        return redirect(url_for('posts.posts'))

    form.title.data = post_to_update.title
    form.body.data = post_to_update.body
    return render_template('posts/update.html', form=form)




@posts_bp.route('/<int:id>/delete')
@login_required
@role_required('end_user')
def delete(id):
    post_to_delete = Post.query.filter_by(id=id).first()

    if not post_to_delete or post_to_delete.userid != current_user.id:
        flash('You are not authorized to delete this post.', 'danger')
        return redirect(url_for('posts.posts'))

    db.session.delete(post_to_delete)
    db.session.commit()

    # Log post deletion event
    security_logger.info(
        f"Post Deleted - Title: {post_to_delete.title}, User: {current_user.email}, IP: {request.remote_addr}"
    )

    flash('Post deleted successfully.', 'success')
    return redirect(url_for('posts.posts'))

